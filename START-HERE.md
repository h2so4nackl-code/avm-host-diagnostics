# Acki Nacki AVM 0.7.4: trei unelte off-chain · v5.0.0

Acest pachet de cod-sursă este independent de proiectele Bridge Diagnostic și nu actualizează contracte, nu semnează mesaje și nu trimite tranzacții.

| Director | Scop | Ce nu dovedește |
|---|---|---|
| block-receipt | Verifică dacă partea AVM corespunde angajamentului blocului; produce un raport local. | Semnături BLS, consens, finalitate sau că ID-ul de intrare vine de la o sursă de încredere. |
| event-index | Index SQLite offline pentru exporturi de evenimente; permite căutare și comparație cu rapoarte de bloc. | Un export GraphQL rămâne o observație, chiar când unele câmpuri coincid. |
| message-watch | Verifică starea unui hash deja existent prin cereri GET, la nodul ales. | Un 404 nu înseamnă tranzacție eșuată; nici `consumed` nu dovedește finalitatea. |

## Ce poți face nou în v5.0.0

- **Block Receipt – triage:** primește un raport review cu digest SHA-256, separă respingerile și degradarea verificării de simplele diferențe și returnează un rezumat fără identificatori de bloc.
- **Event Index – triage-replicas:** transformă un audit de replici salvat într-o listă de verificări prioritare, fără să redeschidă baze SQLite sau să expună detalii despre evenimente.
- **Message Status Watch – triage:** citește o cronologie salvată și fixată prin SHA-256; grupează discrepanțele și lacunele de date, fără să dezvăluie hash-uri, adrese de nod sau căi de fișiere.

Pașii pentru un incident: păstrează rapoartele-sursă local, rulează triage pe fiecare raport și investighează întâi capturile respinse sau nivelul de verificare redus. Poți partaja un rezumat fără să partajezi fișierele-sursă. Verifică separat audiența și conținutul exportului. Rezumatele nu confirmă originea capturilor, consensul sau finalitatea.

Comenzile v4.0, baza SQLite și formatele existente rămân compatibile. Sursele, comenzile și codurile de ieșire sunt în README-ul fiecărei unelte.

## Pornire

1. Extrage arhiva. Fiecare director are propriul README, cu cerințe, comenzi și exemple.
2. Începe cu testele offline. Folosește date de test sau date publice: nu sunt necesare semințe, chei private ori tokenuri.
3. Nu interpreta rezultatele de Shellnet, datele SDK sau simulările ca validare Mainnet.

## SDK și licență

Bază de compatibilitate: [AVM SDK 0.7.4, commit 54ec233](https://github.com/gosh-sh/avm-sdk/commit/54ec233286adc07a53f33545bb41cd3f2a5305f2). [Documentația bibliotecilor host](https://github.com/gosh-sh/avm-sdk/blob/54ec233286adc07a53f33545bb41cd3f2a5305f2/docs/host-libraries.md) separă verificarea angajamentului de verificarea semnăturilor. Bibliotecile host sunt sub [Acki Nacki Node License](https://github.com/gosh-sh/avm-sdk/blob/54ec233286adc07a53f33545bb41cd3f2a5305f2/host/LICENSE.md), nu MIT. Arhiva nu include binare, biblioteci sau blocuri copiate din SDK; unde este cazul, build-ul folosește un checkout separat. Verifică termenii aplicabili înainte de redistribuirea binarelor sau de folosirea în producție.

## Verificare între unelte

Din rădăcina arhivei, după ce ai construit Block Receipt și ai un checkout local curat al SDK la commitul de mai sus:

`python3 test_integration.py --sdk /cale/catre/avm-sdk --block-cli /cale/catre/avm-block-receipt`

Testul verifică toate cele trei comenzi de triaj și folosește două blocuri istorice și exportul de evenimente din checkout. Reproduce și compară lotul, verifică două indexuri SQLite, corelează un mesaj cu răspunsul simulat al nodului și compară apoi două rapoarte de stare. Controlează separat loturile cu capturi respinse, datele care lipsesc dintr-o replică și rapoartele modificate. Datele istorice rămân wire-only, fără atestare de consens, semnături BLS sau finalitate. Nu trimite tranzacții și nu folosește rețeaua live.

`SHA256SUMS` permite să verifici fișierele extrase. Hashurile verifică integritatea, nu constituie o semnătură.

## Comenzi rapide pentru teste

Din directorul arhivei extrase:

`python3 verify_suite.py`

După construirea Block Receipt, testele istorice pot fi incluse astfel:

`python3 verify_suite.py --sdk /cale/catre/avm-sdk --block-cli /cale/catre/avm-block-receipt`

Testele Rust se rulează separat, din directorul block-receipt:

`cargo test --locked`

Pentru compatibilitatea cu baza veche, adaugă `--legacy-event-cli /cale/catre/avm_event_index_0_1.py` la comanda `verify_suite.py`. Folosește copia din arhiva v0.1.0, nu fișierul v1.0.0.

Pentru a verifica și acceptarea unui raport scris de v2.0.0, v3.0.0 sau v4.0.0, adaugă la testul de integrare `--legacy-block-cli /cale/catre/avm-block-receipt-v2` cu un executabil din versiunea indicată, construit din sursele originale.
