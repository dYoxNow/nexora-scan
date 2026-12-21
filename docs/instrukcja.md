# Nexora Scan 3.5.1 · instrukcja

## 1. Projekt

Rozpakuj paczkę na lokalnym dysku i uruchom **nexora-scan.exe**. Program działa z uprawnieniami zwykłego użytkownika.

Przy pierwszym uruchomieniu utwórz PIN aplikacji z 4 lub 6 cyfr. Aplikacja blokuje się po 15 minutach bezczynności. Po pięciu nieudanych próbach kolejną próbę możesz podjąć po 15 minutach. W ustawieniach znajdziesz zapamiętane hasła projektów, import i eksport kopii zapasowych oraz opcje automatycznej rotacji dwóch kopii dziennych i dwóch tygodniowych.

W lewym menu wybierz **Nowy projekt**. Aby dodać projekt spoza biblioteki, użyj **Otwórz lub importuj**. Po odblokowaniu pliku wybierz folder docelowy. Gdy nazwa jest zajęta, wybierz aktualizację albo nadaj nową nazwę. Przy aktualizacji może być potrzebne hasło istniejącego projektu.

Widok **Projekty** (Ctrl+4) umożliwia przeszukiwanie drzewa folderów, sortowanie i filtrowanie projektów. Menu **…** zawiera działania dla wybranej pozycji. Na pasku widać trzy ostatnie projekty. Pełna historia w widoku **Projekty** obejmuje do dziesięciu pozycji. Kliknij pinezkę, aby przypiąć lub odpiąć projekt. Po przypięciu więcej niż czterech projektów przewiń listę **Przypięte**.

Naciśnij Ctrl+F, aby wyszukać widok, polecenie lub projekt. Wpisz **Sieć:**, aby ograniczyć wyniki do jednej sekcji. Wybierz wynik strzałkami i zatwierdź Enterem. Esc zamyka wyszukiwarkę.

Wybierz **Edytuj → Ustawienia → Wybierz folder**. Panel **Projekty** pokazuje wybrany katalog i jego zawartość. Wybierz folder, użyj **+** obok nagłówka **Foldery**, wpisz nazwę i zatwierdź Enterem. **Plik → Nowy projekt** proponuje zapis w zaznaczonym folderze. Okrągła strzałka obok **Foldery** odświeża katalog i rozwinięte podfoldery. Zielony znacznik potwierdza odczyt. Czerwony krzyżyk oznacza błąd, którego opis znajdziesz na pasku stanu. Otwarcie projektu rozwija jego listę hostów. Wybierz hosta, aby pokazać szczegóły na stronie **Sieć**.

W sekcji **Foldery** kliknij **…** po prawej stronie projektu lub podfolderu. Wybierz **Zmień nazwę** (F2), aby zmienić nazwę pliku lub folderu. Rozszerzenie .nexora jest dodawane automatycznie. Nazwa obiektu w danych projektu pozostaje bez zmian. Projekt możesz też przypiąć lub odpiąć. Aby usunąć element, wybierz **Usuń** (Del). Sprawdź nazwę i ścieżkę w oknie potwierdzenia. **Usuń** trwale usuwa element. W przypadku folderu usunięte zostaną również wszystkie pliki i podfoldery, także te niewidoczne w drzewie. **Anuluj** lub Esc zamyka okno bez usuwania. Głównego katalogu zapisów nie można usunąć z aplikacji.

Przeciągnij folder lub plik projektu na folder docelowy. Przenosi to rzeczywiste pliki, w tym całą zawartość folderu. Aplikacja zachowuje przypięcia i historię oraz nie nadpisuje elementów o tej samej nazwie. Aby przenieść element klawiaturą, naciśnij **F6**, przejdź do elementu klawiszem Tab i naciśnij **Ctrl+M**. Przejdź do folderu docelowego i ponownie naciśnij **Ctrl+M**. Esc anuluje wybór.

- Nazwę obiektu wpisujesz bezpośrednio w górnym pasku, w każdej sekcji. Po pierwszym zapisie zmiana nazwy trafia do pliku projektu.
- Menu **Plik** zawiera **Nowy projekt**, **Otwórz** i **Zapisz kopię**. Projekt tylko do odczytu pozwala przeglądać historię. Aby dopisać nowy przegląd, wybierz **Zapisz kopię**.
- Przed skanowaniem utwórz lub otwórz projekt z prawem zapisu. Po pierwszym przeglądzie przycisk zmieni nazwę na **Skanuj ponownie**.
- Domyślny folder projektów to **Dokumenty\nexora-scan**. Rozszerzenie pliku (`.nexora`, `.pdf`, `.csv`, `.zip`, `.json`) program dopisuje sam. Eksporty są dostępne dopiero po zapisaniu projektu na dysku. Ich nazwy mają postać „Review_Projekt_RRRR-MM-DD_GGMM” (także „Changes_…” i „Hosts_Projekt_Filtr_RRRR-MM-DD_GGMM”), z czasem przeglądu. Utworzenie nowego projektu wymaga wolnej nazwy pliku.
- **Autozapis** jest dostępny po pierwszym zapisaniu projektu na dysk, wcześniej przełącznik jest wyszarzony. Gdy jest włączony, zmiany nazwy obiektu, opisów hostów i ustawień skanu zapisują się 1,5 s po ostatniej edycji oraz przy zamykaniu okna. Bez autozapisu zapisuje je **Zapisz** (Ctrl+S). Wyniki skanów zapisują się zawsze od razu.
- Plik z Nexory 1.x otwórz przez **Otwórz** i wybierz **Importuj do nowego projektu**. Oryginał pozostaje bez zmian.

### Hasło i kopie projektów

Przy tworzeniu projektu lub pierwszym zapisie wyników wpisz dwukrotnie hasło o długości co najmniej 8 znaków. Wymagana jest przynajmniej jedna litera, jedna cyfra i jeden znak specjalny. Wybierz unikalną, długą frazę i zachowaj ją w menedżerze haseł. **Nie ma funkcji resetowania hasła.** Zamknięta kłódka oznacza, że projekt wymaga hasła. Po zalogowaniu PIN-em projekty z zapamiętanym hasłem są dostępne bez ponownego wpisywania hasła. Starsze projekty bez szyfrowania nie mają kłódki. Ten sam plik i hasło działają na innym komputerze z wersją Nexora Scan obsługującą szyfrowanie.

Aby zmienić hasło w tym samym pliku, wybierz **Foldery → … → Zmień hasło**. Wpisz dotychczasowe hasło, a następnie dwukrotnie nowe. Aby zachować osobny plik, wybierz **Plik → Zapisz kopię** i ustaw hasło dla kopii. Oryginał zachowuje dotychczasowe hasło. Starsze projekty SQLite otwierają się tylko do odczytu. Zapisz zaszyfrowaną kopię i sprawdź, czy można ją ponownie otworzyć. Oryginalny plik pozostaje nieszyfrowany.

Program szyfruje zawartość projektu za pomocą AES-256-GCM. Klucz wyprowadza z hasła przez PBKDF2-HMAC-SHA256 z losową solą i 600 000 iteracji. Nazwy plików, ścieżki, ustawienia aplikacji, ostatnio używane zakresy, dane wykonawcy i eksportowane raporty nie są chronione hasłem projektu. Używaj dysku z szyfrowaniem i folderu z ograniczonym dostępem. Nie zapisuj poufnych informacji w nazwach plików.

### Nazwy i przewijanie

Nazwy folderów i projektów mogą zawierać litery, w tym polskie, cyfry, spacje i znaki `- _ . ( ) [ ]`. Kropka i spacja nie mogą być na początku ani końcu. Nazwy urządzeń Windows, np. CON czy LPT1, są zastrzeżone. Limit wynosi 80 jednostek UTF-16 dla nazwy bez rozszerzenia i 240 dla pełnej ścieżki. Przy rozpakowywaniu archiwum wybierz krótki katalog docelowy. Długość całej ścieżki zależy też od jego nazwy.

Lista przypiętych projektów i drzewo folderów mają niezależne pionowe paski przewijania. Gdy drzewo jest za szerokie, na dole pojawia się również pasek poziomy.

## 2. Skan

W widokach **Skan**, **Sieć** i **Przeglądy** treść jest wyśrodkowana. Podczas zmniejszania okna najpierw zwężają się marginesy. W widoku **Skan** po otwarciu opcji interfejsy i zakres adresów zajmują dwie trzecie obszaru roboczego, a ustawienia skanu pozostałą część. Kliknij ikonę panelu obok przycisku minimalizacji lub naciśnij **Ctrl+Shift+B**, aby wyświetlić profil, dodatkowe opcje i zapytania OT. Na wąskim ekranie panel opcji tymczasowo zajmuje miejsce panelu projektów. Zamknięcie opcji przywraca poprzedni układ.

Jeśli wcześniej wybrano wycofany tryb pasywny, skanowanie pozostanie zablokowane do ręcznego wyboru profilu. Zapisane wcześniej przeglądy pozostają dostępne.

1. W tabeli **Połączenie** kliknij wiersz karty sieciowej lub przejdź do niego klawiszem Tab i naciśnij Enter. Zaznaczenie wskazuje kółko po lewej. Tabela ma stałą wysokość sześciu wierszy. Kreski oznaczają wolne miejsca. Dalsze interfejsy są dostępne przez pasek przewijania po prawej. Przeciągnij granicę kolumny lub przejdź do niej klawiszem Tab i użyj Shift + ← albo →. Program pamięta proporcje. Dwuklik lub Enter na granicy przywraca domyślne szerokości. Pod tabelą znajdziesz MAC, bramę i DNS wybranej karty. **Odśwież karty** odczytuje je ponownie, na przykład po podłączeniu kabla.
2. Sprawdź zakres. Domyślnie jest to podsieć karty. Przełącznik nad polem wybiera tryb: **Według maski** (adresy, zakresy lub podsieci, np. 10.20.0.0/24) albo **Według adresów od–do** (dwa pola, np. od 10.1.2.1 do 10.3.10.254; adres „od” nie może być wyższy niż „do”). Przy zakresie ponad 1024 adresów program pokazuje ostrzeżenie z szacowanym czasem, bez potrzeby potwierdzania. Twarde limity pozostają: najwyżej 65 536 adresów, a w sieci bez DHCP zakres mniejszy niż /16.
3. Wybierz profil:
   - **OT**: 20 pakietów/s, 4 hosty naraz, 1 połączenie na host, porty typowe dla automatyki i CCTV.
   - **IT**: 200 pakietów/s, 32 hosty naraz, 4 połączenia na host, dodatkowe porty usług biurowych.
   - **Własny** pozwala ustawić 1–100 pakietów/s, 1–32 hosty naraz i 1–4 połączenia na host. Wpisz od 1 do 4096 portów TCP, np. `22, 80, 443, 8000-8010`. Przyciski **Wczytaj OT** i **Wczytaj IT** kopiują ustawienia i porty. Przy wczytywaniu IT tempo zostaje ograniczone do 100 pakietów/s. Powyżej 20 pakietów/s korzystaj z profilu tylko w sieciach bez sterowników.
4. Opcje:
   - **Sprawdzaj porty także na adresach bez odpowiedzi ARP/ICMP** pomaga przy hostach, które nie odpowiadają na ping.
   - **Odczyt SNMP** wysyła zapytania GET z podaną community (domyślnie `public`). Community nie trafia do projektu. Przełączniki z odczytem SNMP dostarczają danych do mapy L2.
   - **Zapytania do sterowników OT** są widoczne od razu, ale każde jest domyślnie wyłączone. Każde jest tylko do odczytu, ale starsze sterowniki mogą źle reagować na nietypowy ruch. Włączaj je po uzgodnieniu z właścicielem instalacji. Puste pole przy usłudze oznacza wyłącznie domyślny port. Pola przyjmują liczby oddzielone przecinkami. Ograniczają zapytania do portów już objętych skanem. Dla UDP dostępne są tylko porty domyślne. Program zapamiętuje listy portów, ale wyłącza przełączniki OT po otwarciu projektu.
   - **Test wyjścia do Internetu** pozostaje włączony po skanie i ponownym uruchomieniu, jeśli go włączysz. Przed zmianą sieci sprawdź to ustawienie. Test sprawdza bramę, DNS karty, DNS i TCP 443 do 1.1.1.1 oraz 9.9.9.9, a także ścieżkę ICMP do 8 skoków. Karta rozwiązuje nazwy one.one.one.one i dns.quad9.net, po czym program sprawdza TCP 443 pod uzyskanymi publicznymi adresami IPv4. Bez bramy program ogranicza się do DNS karty. Szczegóły i czasy odpowiedzi znajdziesz w dzienniku, w przeglądach i w raporcie. Systemy IDS mogą zgłosić ten ruch.
5. Przycisk **Skanuj** (F5) znajduje się na stałym pasku w prawym dolnym rogu widoku **Skan**. Dolny pasek pokazuje postęp. **Edytuj → Kopiuj dziennik** kopiuje dziennik bieżącego projektu do schowka. Włącz **Pełny dziennik**, aby uwzględnić także filtrowane porty i zamknięte usługi. Projekt przechowuje do 6000 ostatnich wpisów. **Esc** zatrzymuje skan w ciągu sekundy i zachowuje wyniki częściowe. Odłączenie kabla przerywa skan.

### Segmenty i wizyty

Pod zakresem znajdziesz pole **Segment**. Program proponuje segment po bramie i adresacji karty, a nową sieć zapisze jako nowy segment. **Segmenty…** pozwala nadać nazwę, rodzaj (LAN, VLAN, routowany, VPN, offline), numer VLAN, notatkę i oczekiwany serwer DHCP. **Punkt podłączenia** opisuje miejsce w szafie lub numer portu. Po skanie przycisk **Następny segment** odświeża karty i dopisuje kolejny skan do tego samego przeglądu (wizyty). Ponowny skan tego samego segmentu zaczyna nowy przegląd. Przegląd nieaktywny dłużej niż 24 godziny zamyka się sam. Segment pominięty w wizycie jest w porównaniu oznaczony jako „Nie sprawdzono”, a nie jako zniknięcie hostów.

Pod zakresem program pokazuje, którędy system wyśle ruch: w podsieci karty, przez bramę karty, inną kartą (przycisk **Wybierz tę kartę**) albo wcale. Zakres bez trasy jest pomijany z ostrzeżeniem. Adresy innej adresacji zauważone w odpowiedziach multicast lub w tablicy ARP przełącznika program wypisuje z podpowiedzią **Dodaj zakres**. Dodanie adresu lub trasy w Windows wymaga uprawnień administratora, więc program tego nie robi.

### Profile

W panelu opcji wybierz profil z listy. **OT** i **IT** są stałe. **Duplikuj jako własny** tworzy kopię, którą możesz zmienić i zapisać (**Zapisz**, **Zapisz jako…**). Menu **…** zmienia nazwę, duplikuje, eksportuje, importuje i usuwa profile. Profile leżą w `%APPDATA%\nexora-scan\profile`. Profil nie zawiera community ani haseł. Przegląd zapamiętuje kopię użytego profilu.

### SNMP v1, v2c i v3

W **Odczyt SNMP** wpisz do pięciu community oddzielonych przecinkami. Program próbuje je po kolei, a w przeglądzie zapisuje tylko wersję i numer pozycji (np. „v2c · community #2”). **Spróbuj też SNMP v1** dodaje wersję 1. **SNMP v3** wymaga nazwy użytkownika oraz haseł co najmniej 8-znakowych: uwierzytelnianie SHA-1 lub SHA-256 i opcjonalnie prywatność AES-128. Community i hasła v3 zostają tylko w pamięci programu i nie trafiają do projektu, profilu ani dziennika.

### Skan przez VPN

Gdy łączysz się z siecią zdalnie, wybierz kartę VPN. Program rozpoznaje tunel po zachowaniu karty: łącze punkt-punkt (L2TP, PPTP, SSTP, IKEv2), adres /32, kartę bez ARP (WireGuard, OpenVPN) albo kartę klienta VPN bez bramy (np. GlobalProtect, AnyConnect, FortiClient). Domyślny zakres to sieć zdalna z tablicy tras tunelu. Hosty są wykrywane pingiem, a porty, usługi i SNMP działają tak samo jak w sieci lokalnej. Przez tunel nie widać adresów MAC ani urządzeń ogłaszających się przez WS-Discovery, SSDP i mDNS. Jeśli brama VPN blokuje ping, włącz **Sprawdzaj porty także na adresach bez odpowiedzi ARP/ICMP**.

Po zakończeniu skanu program dopasowuje hosty do poprzednich przeglądów po MAC, a gdy MAC jest administrowany lokalnie, po parze IP i MAC.

### Przerwany skan i powiadomienie

Hosty znalezione w fazie 1 pojawiają się na stronie skanu od razu, a faza 2 podaje szacowany pozostały czas. Przerwany skan wznowisz przyciskiem **Wznów** na stronie skanu albo w **Podsumowaniu**. Wznowienie dopisuje wyniki do tego samego segmentu i przeglądu. Gdy okno jest w tle, przycisk na pasku zadań miga po końcu skanu. Wyłączysz to w **Ustawienia → Powiadomienia**. Tam też zmienisz **Język interfejsu** (polski albo angielski).

## 3. Sieć

Sekcja **Sieć** pokazuje listę hostów z lokalną wyszukiwarką i kolumnami **IP**, **MAC**, **Nazwa**, **Producent** i **Model**. W menu **Edytuj** możesz skopiować IP lub MAC wybranego hosta i wyczyścić filtry.

Kliknij nagłówek, aby posortować kolumnę. Kolejne kliknięcie odwraca kierunek. Przeciągnij prawą krawędź nagłówka, aby zmienić szerokość. Dwuklik przywraca domyślną szerokość.

Aby usunąć hosta z bieżącego przeglądu, otwórz **Szczegóły**, kliknij ikonę kosza i potwierdź. Jeśli edytujesz opis, najpierw go zapisz. Zachowasz dane źródłowe i pozostałe przeglądy. Kolejny skan może wykryć urządzenie ponownie. Wybierz **Edytuj → Przywróć usunięte hosty z przeglądu**, aby przywrócić wszystkie usunięte wpisy w wybranym przeglądzie.

Kliknij **Szczegóły** w wierszu hosta. Najechanie na wiersz nie wyświetla dymka. Karta otwiera się w prawym panelu. Możesz ją schować i ponownie wyświetlić bez utraty wyboru za pomocą ikony obok minimalizacji lub skrótu **Ctrl+Shift+B**. W zakładce **Dane** znajdziesz nazwę, kategorię, rolę, IP, MAC, lokalizację i dane sprzętu. Zakładka **Więcej** zawiera dodatkowe parametry i notatkę. Przy zmianie hosta zachowuje aktywną zakładkę. Dłuższą zawartość przewiniesz wewnątrz karty. Aby wyczyścić wybór, wybierz ten sam wiersz ponownie, kliknij × lub naciśnij Esc. W polu **Kategoria** wybierz typ urządzenia lub **Bez kategorii**. Program nie przypisuje kategorii na podstawie portów, producenta ani usług. Filtr **Porty i usługi OT** dotyczy samych wyników przeglądu.

W **Adresach** i **Dodatkowych danych urządzenia** możesz poprawić IP, MAC, numer seryjny, system, VLAN, segment, trasę, podsieć, bramę, protokół i wyjście. Wyczyść pole, aby wrócić do odczytu. Zmiany IP i MAC dotyczą opisu hosta i jego adresów na liście oraz w tabeli hostów. Dopasowanie hostów, historia i pomiary korzystają z oryginalnych danych. Przed kolejnym pomiarem sprawdź adres źródłowy.

W zakładce **Dane** uzupełnisz nazwę, rolę, lokalizację, firmware, producenta, model i notatkę. Dane ręczne mają pierwszeństwo przed wykrytymi. **Porty** są pogrupowane według stanu. **Usługi** pokazują najpierw wyniki rozpoznane. Podpowiedź przy przycisku **Pełny skan TCP** podaje szacowany czas dla jednego hosta.

Zakładka **Łącza** pokazuje połączenia hosta, a **Ustalenia** problemy tego hosta z bieżącego przeglądu. W **Historii** zobaczysz porównanie wybranych przeglądów oraz zdarzenia od najnowszego. Kolejne przeglądy bez zmian mają jeden wspólny wpis. Rozwiń **Skąd to wiemy**, aby sprawdzić źródła danych.

Otwórz **Filtry**, aby połączyć tekst, zmianę, otwarte porty, usługę, producenta, stan pól, podsieć, MAC i obecność w przeglądzie. Host musi spełniać wszystkie wybrane warunki. Przy portach wybierz **Dowolny z** lub **Wszystkie z**. Kliknij ✕ przy warunku, aby usunąć tylko ten warunek, albo **Wyczyść**, aby usunąć wszystkie.

Wybierz **Zapisz filtr…** i nadaj nazwę. Kliknij zakładkę, aby zastosować filtr. Liczba w nawiasie pokazuje liczbę pasujących hostów. Menu **…** przy własnej zakładce pozwala ją przemianować, nadpisać lub usunąć. Filtry zapisują się w bieżącym projekcie. Możesz wykluczyć porty, wskazać otwarte porty bez nazwy usługi i wybrać ręcznie przypisany rodzaj urządzenia.

Kolumny listy wybierzesz prawym kliknięciem nagłówka albo z **Widok → Kolumny listy hostów**. Widok **Strefy** pokazuje segmenty i połączenia między nimi. Dwuklik strefy filtruje listę do jej hostów.

Ctrl+E zapisuje tylko widoczne hosty w pojedynczym pliku CSV z nazwą filtra.

## 4. Połączenia L2

W sekcji **Sieć** wybierz **Mapa**. Mapa może zawierać połączenia wykryte przez LLDP, CDP lub FDB oraz dodane ręcznie. Wpis FDB wskazuje port, przez który widać adres. Między urządzeniami może znajdować się kolejny przełącznik.

Na karcie hosta wybierz **Pokaż na mapie**. Otwórz prawy panel (Ctrl+Shift+B). Na liście obok mapy wyszukaj hosta po nazwie, IP lub MAC. Wybierz wynik, żeby wyśrodkować mapę na urządzeniu. W menu **Widok** możesz pokazać wszystkie hosty i etykiety portów.

Układ **Drzewo** prowadzi od korzenia w prawo. Wybierz urządzenie i użyj **Korzeń**, aby zmienić początek drzewa. **Tylko sąsiedzi** ogranicza widok do wybranego urządzenia i jego bezpośrednich połączeń. Gdy co najmniej pięć urządzeń końcowych ma po jednym łączu do tego samego hosta, mapa może pokazać je jako grupę. Kliknij grupę, żeby ją rozwinąć. Grupowanie nie zmienia zapisanych połączeń ani eksportu CSV.

Dostępne są również układy **Piramida** i **Gwiazda**. Przesuń zaznaczony blok za pomocą Shift i strzałek. Delete ukrywa blok na mapie i zachowuje hosta na liście. **Widok → Ułóż od nowa** resetuje przesunięcia i wybór korzenia.

Wybierz **+ Połączenie** i określ urządzenia, porty oraz medium. Przycisk **Łącza** otwiera listę połączeń, którą można edytować. Każdy przegląd ma osobny układ w projekcie. **Widok → Eksport CSV** zapisuje połączenia wraz z portami i źródłem danych.

## 5. Przeglądy i raporty

Otwórz historię przeglądów w prawym panelu (Ctrl+Shift+B). W zakładce **Porównanie** wybierz **Przegląd A** i **Przegląd B**. Kliknięcie wiersza ustawia B, a Shift z kliknięciem ustawia A. Przycisk ⇄ zamienia wybór. Jeżeli A jest późniejszy, program pokaże komunikat i przycisk **Zamień**. Zmiany zawsze liczone są od wcześniejszego do późniejszego przeglądu. Projekt zapamiętuje obie pozycje.

| Wynik | Jak go odczytać |
|---|---|
| Nowy | Brak dopasowania we wcześniejszych danych. |
| Zmieniony | Różnią się adresy, nazwy, usługi, model lub firmware. |
| Nie sprawdzono | Bieżący przegląd nie objął tego urządzenia. |
| Zniknął | Kompletny przegląd objął poprzedni adres i urządzenie nie odpowiedziało. Port, który zniknął, jest raportowany tylko wtedy, gdy skan go sprawdził. |


**Raporty**: wpisz wykonawcę i wybierz raport bieżącego przeglądu albo raport zmian między dwoma przeglądami. Każdy raport jest dostępny jako PDF, CSV (ZIP) i JSON. Archiwum zawiera `hosty.csv`, `porty.csv` i `meta.csv`, a raport zmian dodatkowo `zmiany.csv`. Każdy plik ma jeden nagłówek, separator średnik, kodowanie UTF-8 z BOM i zakończenia CRLF. Daty w tabelach są w formacie ISO 8601 z przesunięciem strefy. PDF ma zawsze układ pionowy A4: stronę tytułową (z logo firmy, jeśli je ustawisz w **Ustawienia → Logo firmy w raporcie**, PNG albo JPEG), a potem listę hostów z otwartymi portami albo listę zmian, z wyśrodkowaną stroną tytułową. Raport zawiera tylko porty otwarte. Przy każdym hoście są MAC, producent, model, firmware, rola, lokalizacja i notatka (wartości wpisane ręcznie mają pierwszeństwo). Te same pola są w raporcie zmian i w eksporcie CSV hostów.

**Zapamiętane ustawienia**: Nexora Scan zapisuje w `%APPDATA%\nexora-scan\ustawienia.json` ostatnią kartę sieciową, zakres, profil, porty, motyw, wykonawcę raportów i ostatni folder. Program pamięta też szerokości kolumn i stan testu wyjścia. Zapytania do sterowników OT są po każdym uruchomieniu wyłączone.

### Audyt przeglądu

Karty przeglądu to **Podsumowanie**, **Porównanie**, **Ustalenia**, **Plan działań**, **Separacja** i **Raporty**. Przełączasz je myszą albo Ctrl+Tab i Ctrl+Shift+Tab.

**Ustalenia** pokazuje problemy znalezione w danych skanu z dowodem, zaleceniem i literą obszaru z art. 21 ust. 2 NIS2. Ustalenie możesz oznaczyć jako zaakceptowane ryzyko albo fałszywy alarm (z uzasadnieniem) i dodać do planu działań. Te same ustalenia widać na karcie hosta w zakładce **Ustalenia**, z przyciskiem **Otwórz w audycie**.

**Plan działań** ma odpowiedzialnego, termin, status i notatkę. Przełącznik **Wg terminu** układa otwarte działania od najbliższego terminu. Działania po terminie są oznaczone.

**Separacja** sprawdza z miejsca, w którym jesteś podłączony, czy hosty innych segmentów odpowiadają. Test uruchomisz ręcznie albo automatycznie po skanie (przełącznik **Test separacji po skanie** w opcjach).

**Raport przeglądu** zapisuje ZIP z `raport.pdf`, `przeglad.json`, `ustalenia.csv`, `dzialania.csv`, `aktywa.csv`, `segmenty.csv` i `separacja.csv`, a obok plik `.sha256`. Raport dokumentuje stan techniczny w chwili badania i stanowi materiał dowodowy. Nie jest potwierdzeniem zgodności z UKSC/NIS2.

Jeśli szablon wymaga pól rejestru zasobów, **Podsumowanie** pokazuje liczbę hostów z brakami i przycisk **Pokaż na liście**. Ten sam warunek jest w filtrach jako **Rejestr zasobów**.

### Szablony

Kreator nowego projektu proponuje szablony wbudowane i własne. **Plik → Zapisz projekt jako szablon…** zapisuje segmenty, profil i test separacji bieżącego projektu. **Plik → Importuj szablon…** i **Eksportuj szablon projektu…** przenoszą szablony między komputerami jako `.json`. Szablon nie zawiera haseł ani community SNMP.

## 6. Skróty

| Klawisz | Działanie |
|---|---|
| Tab / Shift+Tab | Następna lub poprzednia kontrolka |
| Enter / Spacja | Aktywuj kontrolkę |
| Alt+← / Alt+→ | Wstecz lub dalej |
| Ctrl+N / Ctrl+O | Nowy projekt lub otwarcie projektu |
| Ctrl+, | Ustawienia |
| Ctrl+Shift+B | Pokaż lub ukryj prawy panel bieżącego widoku |
| Ctrl+B / F6 | Zwiń lub rozwiń panel projektów / przejdź do drzewa |
| ↑ / ↓, Home / End | Wybierz hosta na liście w drzewie |
| Shift + strzałki | Przesuń węzeł na mapie lub zmień szerokość kolumny na jej krawędzi |
| F10 | Przejdź do menu Plik i otwórz je Enterem |
| Ctrl+Tab / Ctrl+Shift+Tab | Następna lub poprzednia karta przeglądu |
| F1 | Pomoc |
| F5 | Skanuj na stronie Skan |
| Ctrl+M | Wskaż element do przeniesienia, potem folder docelowy |
| Esc | Zatrzymaj skan, zwiń karty hostów |
| Ctrl+1–4 | Skan, Sieć, Przeglądy, Projekty |
| Ctrl+F | Szukaj w aplikacji |
| Ctrl+S | Zapisz projekt lub niezapisane zmiany |
| Ctrl+E | Eksport hostów do CSV |
