# nmaplite

**nmaplite** je mali, edukativni TCP port scanner implementiran u programskom jeziku Python, koji koristi asinkroni model izvođenja (`asyncio`). Alat je konceptualno inspiriran alatom *nmap*, ali je znatno jednostavniji i namijenjen razumijevanju osnovnih principa mrežnog skeniranja i detekcije servisa.

Projekt je razvijen u edukativne svrhe, s naglaskom na čitljivost koda, modularni dizajn i razumijevanje mrežnih protokola.

---

## ✨ Značajke

- TCP *connect scan* metoda
- Asinkrono skeniranje temeljeno na `asyncio`
- Kontrola konkurentnosti (`--concurrency`)
- Ograničavanje brzine skeniranja (`--rate`)
- Detekcija dostupnosti hosta putem TCP konekcija
- Osnovna identifikacija servisa (*service fingerprinting*)
- Podrška za više formata izlaza (tekstualni, JSON, grepabilni)
- Modularna arhitektura pogodna za proširenje

---

## 🧠 Kako alat radi

Alat pokušava uspostaviti TCP konekciju prema odabranim portovima ciljnog hosta. Na temelju ishoda konekcije (uspjeh, odbijanje, vremenski istek ili mrežna pogreška) određuje se stanje porta.

Ako je uključena opcija detekcije servisa, prema otvorenom portu šalju se minimalni protokolno-specifični zahtjevi (npr. HTTP HEAD, SMTP EHLO), a dobiveni odgovori analiziraju se radi identifikacije servisa.

---

## 📦 Struktura projekta

```
nmaplite/
├── pyproject.toml
├── README.md
└── nmaplite/
    ├── __init__.py
    ├── cli.py
    ├── scanner.py
    ├── utils.py
    ├── ports.py
    ├── fingerprints.py
    └── output.py
```

---

## 🚀 Instalacija i pokretanje

### Preduvjeti
- Python **3.10+**
- `pip`

### Instalacija (development mode)
U korijenskom direktoriju projekta izvršiti:

```bash
pip install -e .
```

Time se alat instalira kao Python paket te se registrira naredba `nmaplite` dostupna iz naredbenog retka.

### Provjera instalacije
```bash
nmaplite --help
```

---

## ▶️ Primjeri korištenja

Osnovno skeniranje:
```bash
nmaplite 192.168.56.10
```

Skeniranje određenih portova:
```bash
nmaplite 192.168.56.10 -p 22,80,443
```

Korištenje liste najčešćih portova i detekcija servisa:
```bash
nmaplite 192.168.56.10 --top-ports -sV
```

Kontrola konkurentnosti i brzine skeniranja:
```bash
nmaplite 192.168.56.10 --concurrency 100 --rate 50
```

---

## 📤 Formati izlaza

Alat podržava više formata izlaza:
- **tekstualni** – čitljiv ispis sličan alatu nmap
- **JSON** – pogodan za automatiziranu obradu
- **grepabilni** – pogodan za filtriranje i skriptiranje

---

## ⚠️ Sigurnosna napomena

Ovaj alat namijenjen je **isključivo edukaciji i testiranju u kontroliranim okruženjima**.  
Neovlašteno skeniranje mreža i sustava može predstavljati kršenje zakona ili internih pravila.

Autor ne preuzima odgovornost za neovlaštenu uporabu alata.

---

## 📄 Licenca

Projekt je namijenjen isključivo edukativnoj uporabi.
