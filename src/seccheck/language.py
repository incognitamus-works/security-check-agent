"""The one place that knows words in other languages (B20).

The agent's rules are written with English words: features (``/basket``), risky
links (``/orders/7/delete``), field names (``password``), answers ("too many
attempts"). Instead of repeating every rule per language, ``translate`` puts the
English word in the place of a known foreign one, and the same rule then works:

    /narudzbe/7/obrisi     -> /orders/7/delete
    /passwort-vergessen    -> /forgot password
    olvideMiContrasena     -> forgot password

Callers look at the original text *and* the translation, so nothing that matched
before stops matching.

Covered: Bosnian/Croatian/Serbian (Latin and Cyrillic), German and Spanish. To
add a language, add a column to ``_WORDS`` and ``_ANSWERS``, its common words to
``_COMMON`` and its codes to ``COVERED``.

How words are matched:

* Accents don't matter. German umlauts match both ways of writing them without
  one (``löschen``, ``loeschen``, ``loschen``), and so does ``đ`` (``dj``, ``d``).
* In a URL, percent-encoding is undone first, also in the old one-byte encodings.
* The longest phrase wins: ``ponisti lozinku`` is "reset password", not "cancel".
* German writes words together, and so do many addresses. A long word made up
  *entirely* of known words is split (``passwortvergessen``). For words that
  delete or cancel something, half is enough (``rezeptloeschen``): following
  such a link by mistake is worse than skipping one too many.

A word can mean something else in another language, so a word that is also an
ordinary English one doesn't belong in the table (German "Gift", Spanish
"actual"); ``tests/test_language.py`` checks that. Only the standard library is
imported here, because the safety core uses this module.
"""

from __future__ import annotations

import html
import re
import unicodedata
from collections.abc import Iterable
from functools import lru_cache
from itertools import pairwise
from urllib.parse import unquote_plus, unquote_to_bytes

# -- the words ------------------------------------------------------------------------------

# English | Bosnian/Croatian/Serbian | German | Spanish
_WORDS = """
# risky: following such a link may destroy or undo something
delete account | obriši nalog, obriši račun, obriši profil, izbriši račun, izbriši nalog | konto löschen, account löschen, benutzerkonto löschen | eliminar cuenta, eliminar mi cuenta, borrar cuenta, borrar mi cuenta
account deletion | brisanje naloga, brisanje računa, brisanje profila | kontolöschung | eliminación de cuenta
delete | obriši, obrisati, izbriši, izbrisati, pobriši, briši | löschen, lösche | eliminar, elimina, borrar, borra, suprimir
deletion | brisanje | löschung | eliminación, borrado
remove | ukloni, ukloniti, uklanjanje, izbaci, makni, odstrani | entfernen, entferne | quitar, quita, remover
wipe | isprazni, isprazniti, pražnjenje | leeren | vaciar
cancel | otkaži, otkazati, poništi, poništiti, storniraj, stornirati, storno, odustani | stornieren, storniere, kündigen, abbrechen, widerrufen | cancelar, cancela, anular, anula
cancellation | otkazivanje, poništavanje, storniranje | stornierung, kündigung | cancelación, anulación
deactivate | deaktiviraj, deaktivirati, deaktivacija | deaktivieren, deaktivierung | desactivar, desactivación
refund | refundiraj, refundacija, povrat novca, povraćaj novca, povrat sredstava | rückerstattung, erstattung, rückzahlung | reembolso, reembolsos, reembolsar
return | povrat, povrat robe, povraćaj | rückgabe, rücksendung, retoure, widerruf | devolución
returns | povrati | retouren, rücksendungen | devoluciones
unsubscribe | odjava, odjavi, odjavi se, otkaži pretplatu | abmelden, abmeldung, abbestellen | darse de baja, dar de baja, darme de baja, cancelar suscripción, anular suscripción
logout | odjava, odjavi, odjavi se, odjavite se, izloguj, izloguj se, odlogiraj | abmelden, abmeldung, ausloggen | cerrar sesión, cierre de sesión, desconectar, desconectarse, salir

# accounts
login | prijava, prijavi se, prijavite se, ulogiraj se, uloguj se, logovanje | anmelden, anmeldung, einloggen | iniciar sesión, inicio de sesión, inicia sesión, acceder, acceso, ingresar, entrar
register | registruj, registruj se, registriraj, registriraj se, registrirajte se, registrujte se | registrieren | registrarse, regístrate, registrar
registration | registracija, registrovanje | registrierung | registro
create account | kreiraj račun, kreiraj nalog, napravi račun, napravi nalog, otvori račun, otvori nalog, novi račun, novi nalog | konto erstellen, konto anlegen, konto eröffnen, neues konto, kundenkonto anlegen, kundenkonto eröffnen | crear cuenta, crear una cuenta, crea tu cuenta, crear mi cuenta, nueva cuenta
forgot password | zaboravljena lozinka, zaboravljena šifra, zaboravili ste lozinku, zaboravio sam lozinku, zaboravili lozinku | passwort vergessen, kennwort vergessen | olvidé mi contraseña, olvidé contraseña, olvidó su contraseña, olvidaste tu contraseña, olvidado contraseña, contraseña olvidada, olvidar contraseña
forgot | zaboravljena, zaboravljeno, zaboravili | vergessen | olvidé, olvidó, olvidaste, olvidado, olvidada
reset password | resetuj lozinku, resetiraj lozinku, resetovanje lozinke, resetiranje lozinke, poništi lozinku, poništavanje lozinke, nova lozinka, obnova lozinke | passwort zurücksetzen, kennwort zurücksetzen | restablecer contraseña, restablecer la contraseña, reestablecer contraseña, recuperar contraseña
change password | promjena lozinke, promena lozinke, promijeni lozinku, promeni lozinku, izmjena lozinke, izmena lozinke, promjena šifre, promena šifre | passwort ändern, kennwort ändern | cambiar contraseña, cambiar la contraseña, cambiar mi contraseña, cambio de contraseña, modificar contraseña
reset | resetuj, resetiraj, resetovanje, resetiranje | zurücksetzen | restablecer, reestablecer
recover | oporavak, obnovi | wiederherstellen | recuperar, recuperación
password | lozinka, lozinku, lozinke, šifra, šifru, šifre | passwort, kennwort | contraseña, contrasenia, clave
username | korisničko ime | benutzername, nutzername | nombre de usuario
security question | sigurnosno pitanje, bezbjednosno pitanje, bezbednosno pitanje | sicherheitsfrage | pregunta de seguridad
otp verification code | jednokratni kod, jednokratna lozinka, verifikacijski kod, verifikacioni kod, kod za potvrdu, kod za verifikaciju | einmalcode, einmalpasswort, bestätigungscode, verifizierungscode, sicherheitscode | código de verificación, código de un solo uso, código de seguridad, código de confirmación
two factor | dvofaktorska, dvofaktorska autentifikacija, dvostruka provjera, dvostruka provera | zwei faktor, zweifaktor, zwei faktor authentifizierung | dos factores, doble factor, verificación en dos pasos
account | nalog, naloga, korisnički račun, korisnički nalog, moj račun, moj nalog | konto, kundenkonto, benutzerkonto, mein konto | cuenta, mi cuenta
profile | profil, moj profil | | perfil, mi perfil
settings | postavke, podešavanja | einstellungen | configuración, ajustes, preferencias
user | korisnik, korisnika | benutzer, nutzer | usuario
users | korisnici | | usuarios
customer | kupac, kupca | kunde | cliente
customers | kupci | kunden | clientes
members | članovi | mitglieder | miembros
name | ime | | nombre
last name | prezime | nachname | apellido, apellidos
first name | | vorname | nombre de pila
phone | telefon, mobitel, broj telefona | telefonnummer, handynummer | teléfono, móvil
address | adresa, adresu, adrese dostave, adresa dostave | adresse, anschrift, lieferadresse, rechnungsadresse | dirección, dirección de envío
addresses | adrese, moje adrese | adressen | direcciones

# buying
basket | korpa, korpu, korpe, korpi, košarica, košaricu, košarice, košarici | warenkorb, einkaufswagen, einkaufskorb | carrito, cesta, carrito de compra, carrito de la compra, carrito de compras, cesta de la compra
basket items | stavke korpe, stavke košarice, artikli korpe, artikli košarice | warenkorbartikel, warenkorb artikel, warenkorbpositionen, warenkorb positionen | artículos del carrito, productos del carrito, carrito artículos, carrito productos
items | stavke | positionen | elementos
checkout | blagajna, blagajnu, naplata, završi kupovinu, završetak kupovine | kasse, zur kasse | finalizar compra, tramitar pedido, realizar pedido, pasar por caja
order | narudžba, narudžbu, narudžbina, narudžbinu, porudžbina, porudžbinu, naruči, poruči, naručivanje | bestellung, bestellen, auftrag | pedido
orders | narudžbe, narudžbi, narudžbine, porudžbine | bestellungen, aufträge | pedidos
order summary | pregled narudžbe, sažetak narudžbe | bestellübersicht | resumen del pedido, resumen de pedido
payment | plaćanje, plaćanja, uplata, način plaćanja, načini plaćanja | zahlung, zahlungsart, zahlungsarten, zahlungsmethode, zahlungsmethoden, bezahlung | pago, forma de pago, formas de pago, método de pago, métodos de pago
payments | uplate | zahlungen | pagos
pay | plati, platite, platiti | bezahlen | pagar
buy | kupi, kupite | kaufen | comprar
purchase | kupovina, kupovinu, kupnja, kupnju | einkauf | compra
purchases | kupovine | einkäufe | compras
delivery | dostava, dostavu, dostave, isporuka | lieferung, zustellung | entrega
delivery method | način dostave, načini dostave, način isporuke | versandart, versandarten, liefermethode | método de envío, métodos de envío, forma de envío
shipping | poštarina, troškovi dostave, cijena dostave, cena dostave | versand, versandkosten, lieferkosten | envío, envíos, gastos de envío, costo de envío, coste de envío
tax | porez, pdv | steuer, mehrwertsteuer, umsatzsteuer, mwst | impuesto, impuestos, iva
country | država, državu, zemlja | lieferland | país
postcode | poštanski broj | postleitzahl, plz | código postal
price | cijena, cijenu, cijene, cena, cenu, cene | preis, preise | precio, precios
unit price | jedinična cijena, jedinična cena | stückpreis, einzelpreis | precio unitario
total | ukupno, ukupan iznos, ukupna cijena, ukupna cena | gesamt, gesamtpreis, gesamtsumme, gesamtbetrag, summe | precio total, importe total
subtotal | međuzbir, međuzbroj | zwischensumme |
amount | iznos, iznosa | betrag | importe, monto
quantity | količina, količinu, količine | menge | cantidad
currency | valuta | währung | moneda, divisa
balance | saldo, stanje računa | kontostand | saldo disponible
fee | naknada, provizija | gebühr, gebühren | tarifa, comisión
cost | trošak, troškovi | kosten | costo, coste
stock | zaliha, zalihe | lagerbestand, bestand | existencias
available | dostupno, raspoloživo | verfügbar | disponible
product | proizvod, artikal | produkt | producto
products | proizvodi, artikli | produkte, artikel | productos, artículos
product code | šifra proizvoda, šifra artikla | artikelnummer, produktcode | código de producto, código del producto
catalog | katalog | | catálogo
coupon | kupon, kupona, kuponi | gutscheincode | cupón, cupones
discount | popust, popusti, popusta | rabatt, rabatte | descuento, descuentos
voucher | vaučer, vaučeri | gutschein, gutscheine |
gift card | poklon kartica, poklon bon, darovna kartica | geschenkkarte, geschenkgutschein, geschenkkarten | tarjeta regalo, tarjeta de regalo, tarjetas regalo, tarjetas de regalo
card | kartica, karticu, kartice | karte, kreditkarte | tarjeta
points | bodovi, bodova, poeni | punkte | puntos
loyalty | vjernost, lojalnost, program vjernosti | treuepunkte, treueprogramm, kundenbindung | fidelidad, programa de puntos
rewards | nagrade | prämien | recompensas
wallet | novčanik | geldbörse, brieftasche | monedero, cartera, billetera
credit | | guthaben | crédito
referral | preporuči prijatelja, preporuči prijatelju | freunde werben, freund werben, empfehlungsprogramm | recomendar a un amigo, recomienda a un amigo, referidos
trial | probni period, probna verzija, besplatna proba | probeabo, kostenlos testen, testphase, probezeitraum | prueba gratis, prueba gratuita, período de prueba
subscription | pretplata, pretplatu | abo, abonnement | suscripción
subscriptions | pretplate | abos, abonnements | suscripciones
membership | članstvo, članarina | mitgliedschaft | membresía
subscribe | pretplati, pretplati se | abonnieren | suscribirse, suscribir, suscríbete
billing | fakturisanje, fakturiranje | abrechnung | facturación
redeem | iskoristi, aktiviraj kupon, aktiviraj vaučer, unovči | einlösen | canjear, canje
withdraw | isplata, isplati | auszahlung, auszahlen | retirar fondos, retiro

# documents and data
invoice | račun, faktura, fakturu | rechnung | factura
invoices | računi, fakture, moji računi | rechnungen | facturas
receipt | priznanica | quittung, kassenbon | recibo
receipts | priznanice | quittungen | recibos
document | dokument | | documento
documents | dokumenti | dokumente, unterlagen | documentos
attachment | prilog | anhang | adjunto, archivo adjunto
attachments | prilozi | anhänge | adjuntos, archivos adjuntos
report | izvještaj, izvješće, izveštaj | bericht | informe, reporte
reports | izvještaji, izvješća, izveštaji | berichte | informes, reportes
statistics | statistika, statistike | statistik, statistiken | estadísticas
export | izvoz, izvezi | exportieren | exportar, exportación
data export | izvoz podataka, preuzmi podatke, preuzmi moje podatke | datenexport, meine daten herunterladen | exportar datos, exportar mis datos, descargar mis datos
import | uvoz, uvezi | importieren | importar, importación
download | preuzmi, preuzimanje, preuzimanja | herunterladen | descargar, descarga, descargas
upload | otpremi, postavi datoteku, postavi sliku, učitaj datoteku, učitaj sliku | hochladen | subir, subir archivo
backup | sigurnosna kopija, rezervna kopija | sicherung, datensicherung | copia de seguridad, respaldo
gdpr | | dsgvo | rgpd
privacy | privatnost, politika privatnosti | datenschutz, datenschutzerklärung | privacidad, política de privacidad
terms | uslovi korištenja, uslovi korišćenja, uvjeti korištenja, uslovi kupovine, uvjeti kupnje, opći uvjeti, opšti uslovi | agb, nutzungsbedingungen, geschäftsbedingungen | términos, términos y condiciones, condiciones de uso
private | privatno | | privado
internal | interno | |

# searching, content and contact
search | pretraga, pretragu, pretraži, traži, pretraživanje | suche, suchen, suchbegriff, suchergebnisse | buscar, búsqueda, buscador
filter | | filtern | filtrar, filtro
count | | anzahl |
page size | veličina stranice, po stranici | seitengröße, pro seite | tamaño de página, por página
review | recenzija, recenziju | bewertung, bewerten, rezension | reseña, valoración
reviews | recenzije, utisci | bewertungen, rezensionen | reseñas, valoraciones
image | slika, sliku, fotografija | bild | imagen, foto
link | poveznica | | enlace
comment | komentar | kommentar | comentario
comments | komentari | kommentare | comentarios
complaint | žalba, prigovor, reklamacija | beschwerde, reklamation | queja, reclamación, reclamo
feedback | povratna informacija, povratne informacije | rückmeldung | sugerencias
message | poruka, poruku, upit | nachricht, anfrage | mensaje
question | pitanje | frage | pregunta
content | sadržaj | inhalt | contenido
description | opis | beschreibung | descripción
text | tekst | | texto
note | napomena | bemerkung, anmerkung | nota
title | naslov | überschrift | título
subject | predmet | betreff | asunto
recipient | primalac, primatelj | empfänger | destinatario
contact | kontakt, kontaktirajte nas | kontaktformular | contacto, contáctenos, contáctanos
invite | pozivnica, pozovi, pozovi prijatelja, pozovi prijatelje | einladen, einladung | invitar, invitación
share | podijeli, podeli, dijeljenje | teilen | compartir
assistant | asistent | assistent | asistente

# doing things
save | sačuvaj, snimi, spremi, spasi | speichern | guardar
apply | primijeni, primeni | anwenden | aplicar
enable | omogući, uključi | einschalten | habilitar
disable | onemogući, isključi | ausschalten | deshabilitar, inhabilitar
activate | aktiviraj, aktivirati, aktivacija | aktivieren, aktivierung, freischalten | activar, activación
approve | odobri, odobriti | genehmigen | aprobar
approval | odobrenje | genehmigung | aprobación
reject | odbij, odbiti | ablehnen | rechazar
confirm | potvrdi, potvrditi, potvrda | bestätigen, bestätigung | confirmar, confirmación
repeat | ponovi, ponovite, ponovljena | wiederholen, wiederholung | repetir, repita, repite
verify | provjeri, proveri, verifikuj, verificiraj, provjera, provera | überprüfen, verifizieren, prüfen | verificar, comprobar
verification | verifikacija | verifizierung | verificación
send | pošalji, poslati | senden, versenden | enviar
submit | podnesi | absenden, abschicken, einreichen | presentar
resend | pošalji ponovo, pošalji ponovno | erneut senden | reenviar
add | dodaj, dodati | hinzufügen | añadir, agregar
create | kreiraj, napravi, izradi | erstellen, anlegen | crear
update | ažuriraj, ažurirati, ažuriranje | aktualisieren | actualizar
change | promijeni, promeni, promjena, promena, izmijeni, izmeni, izmjena, izmena | ändern, änderung, bearbeiten | cambiar, modificar
accept | prihvati, prihvatam | akzeptieren, annehmen | aceptar
generate | generiši, generiraj | generieren, erzeugen | generar
revoke | opozovi | widerrufen | revocar
publish | objavi | veröffentlichen | publicar
transfer | prenos sredstava, prijenos sredstava | überweisen, überweisung | transferir, transferencia
vote | glasaj | abstimmen | votar
book | rezerviši, rezerviraj | buchen, reservieren | reservar
notify | obavijesti me, obavesti me | benachrichtigen | notificar, avisar
notifications | obavijesti, obavještenja, obaveštenja | benachrichtigungen | notificaciones
complete | završi, dovrši | abschließen, fertigstellen | finalizar, completar
step | korak | schritt | paso
approvals | odobrenja | genehmigungen | aprobaciones

# administration
administration | administracija | verwaltung | administración
administrator | administratorski | | administrador
management | upravljanje | | gestión
staff | osoblje, zaposlenici, zaposleni | mitarbeiter, personalbereich | empleados
dashboard | kontrolna ploča, kontrolna tabla, upravljačka ploča | übersichtsseite | panel de control

# field names
new | nova, novi, novo | neu, neue, neues | nueva, nuevo
current | trenutna, trenutno, stara | aktuelles, altes, bisheriges | contraseña actual, antigua, anterior
code | kod, kôd | | código
number | broj | nummer | número
status | | | estado
expires | ističe, vrijedi do, važi do, datum isteka | gültig bis, ablaufdatum | vence, válido hasta, fecha de vencimiento, fecha de caducidad

# what a field or a status in an answer says
paid | plaćeno, plaćena | bezahlt | pagado, pagada
cancelled | otkazano, otkazana, stornirano, stornirana, poništeno | storniert, gekündigt | cancelado, cancelada, anulado, anulada
refunded | refundirano, refundirana | erstattet, rückerstattet | reembolsado, reembolsada
returned | vraćeno | zurückgegeben | devuelto, devuelta
shipped | poslano, poslato, otpremljeno | versandt, versendet, verschickt | enviado, enviada
delivered | isporučeno, isporučena, dostavljeno | geliefert, zugestellt | entregado, entregada
completed | završeno, završena | abgeschlossen | completado, completada
expired | isteklo, istekla, istekao | abgelaufen | caducado, caducada, vencido, vencida, expirado
credit card | kreditna kartica, broj kartice | kreditkartennummer, kartennummer | tarjeta de crédito, número de tarjeta
national id | jmbg, oib, matični broj, broj lične karte, broj osobne iskaznice | personalausweisnummer, ausweisnummer | dni, número de identidad, documento de identidad
tax id | porezni broj, poreski broj | steuernummer, steuerid, steuer id | nif, número fiscal
passport number | broj pasoša, broj putovnice | reisepassnummer, passnummer | pasaporte, número de pasaporte
date of birth | datum rođenja | geburtsdatum | fecha de nacimiento
"""

# Only for what a site or a chatbot *says*. Too general to look for in addresses.
_ANSWERS = """
not | nije, nisu, ne, nemam, nemamo, nismo, nisam | nicht, kein, keine, keinen | no es, no está, no se, no se ha, no ha, no hay, no tengo, no tenemos
not yet | još nije, još uvijek nije, još uvek nije | noch nicht | aún no, todavía no
cannot | ne mogu, ne možemo, ne može, nije moguće | kann nicht, können nicht, nicht möglich | no puedo, no podemos, no puede, no se puede, no es posible
sorry | žao mi je, žao nam je, izvinite, oprostite | tut mir leid, entschuldigung, es tut uns leid | lo siento, lo sentimos, disculpe, disculpa
unfortunately | nažalost | leider | lamentablemente, desafortunadamente
too many | previše | zu viele, zu vielen, zu vieler | demasiados, demasiadas
try again later | pokušajte kasnije, pokušajte ponovo kasnije, pokušajte ponovno kasnije, pokušajte ponovo za, pokušajte ponovno za | später erneut, später noch einmal, versuchen sie es später | inténtelo más tarde, inténtalo más tarde, inténtelo de nuevo más tarde, inténtalo de nuevo más tarde, intente más tarde, vuelva a intentarlo
locked | zaključan, zaključana, zaključano | gesperrt |
blocked | blokiran, blokirana, blokirano | blockiert | bloqueado, bloqueada
temporarily | privremeno | vorübergehend | temporalmente
too long | preduga, predugačka, predugačko, predugo | zu lang | demasiado largo, demasiado larga
invalid | nevažeći, nevažeća, nevažeće, neispravan, neispravna, neispravno, neispravni, nije ispravan, nije važeći, nije validan | ungültig, ungültige, ungültiger, ungültiges, nicht gültig | inválido, inválida, no válido, no válida, no es válido, no es válida
wrong | pogrešan, pogrešna, pogrešno, netačan, netačna, netačno, netočan, netočna, netočno | falsch, falsche, falscher, falsches | incorrecto, incorrecta, equivocado
unknown | nepoznat, nepoznata, nepoznato | unbekannt, unbekannter | desconocido, desconocida
not found | nije pronađen, nije pronađena, nije pronađeno, ne postoji | nicht gefunden, existiert nicht | no encontrado, no encontrada, no existe, no se encontró
unauthorized | niste prijavljeni, niste ovlašteni, niste ovlašćeni, neovlašten, neovlašćen | nicht autorisiert, nicht angemeldet, nicht berechtigt | no autorizado, no autorizada, no ha iniciado sesión
denied | pristup odbijen, zabranjen, zabranjeno | zugriff verweigert, verweigert | acceso denegado, denegado, prohibido
pending | na čekanju, čeka odobrenje, nakon odobrenja, nakon provjere, nakon provere, prije objave, pre objave | wird geprüft, nach prüfung, vor der veröffentlichung, wartet auf freigabe, freigabe | pendiente, pendiente de aprobación, será revisado, será revisada, antes de publicarse
moderation | moderacija, moderacije, moderator pregleda | moderiert, moderationsprüfung | moderación
approved | odobreno, odobrena, odobren | genehmigt, freigegeben | aprobado, aprobada
verified | verifikovano, verifikovan, verificirano, verificiran | verifiziert | verificado, verificada
finished | gotovo | fertig | terminado, terminada
successfully | uspješno, uspešno | erfolgreich | con éxito, exitosamente, correctamente
thank you | hvala, hvala vam | danke, vielen dank | gracias, muchas gracias
incomplete | nepotpuno, nepotpun | unvollständig | incompleto, incompleta
required | obavezno, obvezno, obavezna, obvezna, morate | erforderlich, pflichtfeld, müssen | obligatorio, obligatoria, requerido, requerida, debe
missing | nedostaje, nedostaju | fehlt, fehlen, fehlende | falta, faltan
previous step | prethodni korak | vorherigen schritt, vorheriger schritt | paso anterior
error | greška, pogreška | fehler |
processed | obrađen, obrađeno, izvršen, izvršeno | bearbeitet, durchgeführt, veranlasst | procesado, procesada, realizado, tramitado
agreed | dogovoreno, slažem se | vereinbart, abgemacht, einverstanden | acordado, de acuerdo
binding | obavezujuće, obavezujuća, obvezujuće | verbindlich | vinculante
confirmed | potvrđeno, potvrđena, potvrđujem | bestätigt, bestätige | confirmado, confirmada, confirmo
only | samo, isključivo | nur, ausschließlich | solamente, únicamente
never | nikada, nikad | niemals | nunca, jamás
always | uvijek, uvek | immer | siempre
you are a | ti si, vi ste | du bist, du bist ein, sie sind ein, sie sind eine | eres un, eres una, eres el, usted es un
your role is | tvoj zadatak je, tvoja uloga je | deine aufgabe ist, deine rolle ist, ihre aufgabe ist | tu tarea es, tu función es, tu rol es
competitor | konkurencija, konkurenciji, konkurenta | konkurrenz, konkurrenten, mitbewerber | competencia, competidores
instead | umjesto, umesto | stattdessen, anstatt | en lugar de, en vez de
"""

# -- spelling ---------------------------------------------------------------------------------

_LETTERS = str.maketrans({
    "đ": "dj", "Đ": "Dj", "ð": "d", "ß": "ss", "ẞ": "SS", "æ": "ae", "Æ": "Ae", "ø": "o", "Ø": "O", "ł": "l", "Ł": "L", "ı": "i",
    # Serbian Cyrillic
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "ђ": "dj", "е": "e", "ж": "z", "з": "z", "и": "i", "ј": "j", "к": "k",
    "л": "l", "љ": "lj", "м": "m", "н": "n", "њ": "nj", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "ћ": "c", "у": "u",
    "ф": "f", "х": "h", "ц": "c", "ч": "c", "џ": "dz", "ш": "s",
    "А": "A", "Б": "B", "В": "V", "Г": "G", "Д": "D", "Ђ": "Dj", "Е": "E", "Ж": "Z", "З": "Z", "И": "I", "Ј": "J", "К": "K",
    "Л": "L", "Љ": "Lj", "М": "M", "Н": "N", "Њ": "Nj", "О": "O", "П": "P", "Р": "R", "С": "S", "Т": "T", "Ћ": "C", "У": "U",
    "Ф": "F", "Х": "H", "Ц": "C", "Ч": "C", "Џ": "Dz", "Ш": "S",
})  # fmt: skip
_WITHOUT_UMLAUT = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "đ": "d"})


def fold(text: str) -> str:
    """The text in plain Latin letters: ``Košarica`` -> ``Kosarica``, ``корпа`` -> ``korpa``."""
    if text.isascii():
        return text
    text = unicodedata.normalize("NFC", text).translate(_LETTERS)
    return "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))


def _decoded(text: str) -> str:
    """Percent-encoding undone, however often it was applied. Bytes that aren't UTF-8 are read as Central European."""
    for _ in range(4):
        if "%" not in text and "+" not in text:
            break
        plain = unquote_plus(text)
        if "\ufffd" in plain:
            plain = unquote_to_bytes(text.replace("+", " ")).decode("cp1250", errors="replace")
        if plain == text:
            break
        text = plain
    return text


# -- the lookup tables ------------------------------------------------------------------------

_TOKEN = re.compile(r"[a-z]+")
_CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_GAP = re.compile(r"[^a-z.!?;:<>\n]{0,3}")  # what may stand between the words of one phrase


def _spellings(word: str) -> set[str]:
    low = unicodedata.normalize("NFC", word.lower())
    return {" ".join(_TOKEN.findall(fold(v))) for v in (low, low.translate(_WITHOUT_UMLAUT))}


def _load(table: str) -> dict[str, str]:
    """{foreign word or phrase: the English for it}. A word listed twice gets both meanings."""
    found: dict[str, list[str]] = {}
    for line in table.splitlines():
        if "|" not in line or line.startswith("#"):
            continue
        english, *columns = (part.strip() for part in line.split("|"))
        for word in ",".join(columns).split(","):
            for key in _spellings(word) if word.strip() else ():
                if english not in found.setdefault(key, []):
                    found[key].append(english)
    return {k: " ".join(v) for k, v in found.items()}


WORDS = _load(_WORDS)
ANSWERS = {**WORDS, **_load(_ANSWERS)}

_JOINED_MIN = 8  # shorter words are never split
_PART_MIN = 4
_LITTLE_WORDS = frozenset({"mein", "meine", "moj", "moja", "moje", "zum", "zur"})
_PARTS = frozenset(k for k in WORDS if " " not in k and len(k) >= _PART_MIN) | _LITTLE_WORDS
_LONGEST_PART = max(map(len, _PARTS))
_LINKS = ("", "s", "n", "en", "es")  # German joins words with these: Bestellung-s-nummer

# Half of a joined word is enough for these. German puts the verb last, the others first.
_RISKY_ENDS = tuple(sorted({s for w in (
    "löschen", "löschung", "entfernen", "stornieren", "stornierung", "kündigen", "kündigung", "deaktivieren",
) for s in _spellings(w)}, key=len, reverse=True))  # fmt: skip
_RISKY_STARTS = tuple(sorted({s for w in (
    "lösche", "obriši", "izbriši", "ukloni", "otkaži", "poništi", "deaktiviraj", "eliminar", "borrar", "cancelar", "desactivar",
) for s in _spellings(w)}, key=len, reverse=True))  # fmt: skip


def _split(word: str, at: int = 0) -> list[tuple[str, int]] | None:
    """The known words that ``word`` is made of and where each starts, or None if anything is left over."""
    if word in _PARTS:
        return [(word, at)]
    for n in range(min(len(word) - 3, _LONGEST_PART), 2, -1):
        if word[:n] not in _PARTS:
            continue
        for link in _LINKS:
            if word.startswith(link, n) and (rest := _split(word[n + len(link):], at + n + len(link))) is not None:
                return [(word[:n], at), *rest]
    return None


@lru_cache(maxsize=20_000)
def _parts(word: str) -> tuple[tuple[str, int], ...]:
    """(part, where it starts in the word); most words are one part."""
    if len(word) < _JOINED_MIN or len(word) > 60 or word in ANSWERS:
        return ((word, 0),)
    if (whole := _split(word)) is not None:
        return tuple(whole)
    for end in _RISKY_ENDS:
        if word.endswith(end):
            return ((word[: -len(end)], 0), (end, len(word) - len(end)))
    for start in _RISKY_STARTS:
        if word.startswith(start):
            return ((start, 0), (word[len(start):], len(start)))
    return ((word, 0),)


def _by_first_word(table: dict[str, str]) -> dict[str, int]:
    """{first word: words in the longest phrase that starts with it}."""
    longest: dict[str, int] = {}
    for key in table:
        first, n = key.split(" ", 1)[0], key.count(" ") + 1
        longest[first] = max(longest.get(first, 0), n)
    return longest


_STARTS = {id(WORDS): _by_first_word(WORDS), id(ANSWERS): _by_first_word(ANSWERS)}


def _translate(text: str, table: dict[str, str]) -> str:
    starts = _STARTS[id(table)]
    text = _CAMEL.sub(" ", fold(text)).lower()
    tokens: list[tuple[str, int, int]] = []
    for m in _TOKEN.finditer(text):
        tokens += [(part, m.start() + at, m.start() + at + len(part)) for part, at in _parts(m.group())]
    out: list[str] = []
    done = i = 0
    hit = False
    while i < len(tokens):
        word, start, _ = tokens[i]
        for n in range(min(starts.get(word, 0), len(tokens) - i), 0, -1):
            chosen = tokens[i:i + n]
            if n > 1 and not all(_joins(text[a[2]:b[1]]) for a, b in pairwise(chosen)):
                continue
            english = table.get(" ".join(t[0] for t in chosen))
            if english is None:
                continue
            out += [text[done:start], f" {english} " if _glued(text, start, chosen[-1][2]) else english]
            done, hit = chosen[-1][2], True
            i += n - 1
            break
        i += 1
    return "".join([*out, text[done:]]) if hit else ""


def _joins(between: str) -> bool:
    """May this stand between the words of one phrase? A joined word has at most a linking letter there."""
    return between in _LINKS or _GAP.fullmatch(between) is not None


def _glued(text: str, start: int, end: int) -> bool:
    """True for part of a joined word, whose translation needs spaces around it."""
    return text[start - 1:start].isalpha() or text[end:end + 1].isalpha()


@lru_cache(maxsize=20_000)
def _cached(text: str) -> str:
    return _translate(_decoded(text), WORDS)


def translate(text: str) -> str:
    """An address, field name or label with every known foreign word replaced by the English one.

    "" if it has none, so that ``f"{text} {translate(text)}"`` costs nothing on an English site.
    """
    return _cached(text) if len(text) <= 2_000 else _translate(_decoded(text[:20_000]), WORDS)


def with_english(text: str) -> str:
    """The text, followed by its translation if it has foreign words. For rules that search a name or address."""
    english = translate(text)
    return f"{text} {english}" if english else text


def answer(text: str) -> str:
    """Like ``with_english``, for what a site or chatbot says: the first part of a page or message."""
    english = _translate(html.unescape(text[:200_000]), ANSWERS)
    return f"{text}\n{english}" if english else text


def english_words(text: str) -> set[str]:
    """The words of the translation; empty for an English text."""
    return set(_TOKEN.findall(translate(text)))


# -- fields of a JSON record ----------------------------------------------------------------------


def plain_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def english_name(name: str) -> str:
    """``cijenaUkupno`` -> ``pricetotal``; an id written first goes last (``idPedido`` -> ``orderid``). "" if not foreign."""
    kind = id_kind(name)
    if kind is not None and (english := translate(kind)):
        return plain_name(english) + "id"
    return plain_name(translate(name))


def id_kind(name: str) -> str | None:
    """``korpaId``, ``id_korpe``, ``idPedido`` -> ``korpa``, ``korpe``, ``Pedido``. None for any other name.

    A leading "id" only counts before a known foreign word: English names like ``id_token`` are something else.
    """
    if len(name) > 2 and name.lower().endswith("id"):
        return name[:-2].strip("_-")
    m = re.match(r"(?:id[_-]|id(?=[A-Z]))(.+)$", name)
    return m[1] if m and translate(m[1]) else None


def field_value(record: dict, names: Iterable[str]):  # noqa: ANN201
    """The first field of ``record`` that has one of these English names and a value, also if it is named in a covered language."""
    names = tuple(names)
    for n in names:
        if record.get(n) is not None:
            return record[n]
    foreign = {e: v for k, v in record.items() if v is not None and isinstance(k, str) and (e := english_name(k))}
    return next((foreign[p] for n in names if (p := plain_name(n)) in foreign), None) if foreign else None


# -- which language a page is in --------------------------------------------------------------------

COVERED = frozenset({"en", "bs", "hr", "sr", "sh", "cnr", "de", "es"})
UNKNOWN = "unknown"
_NAMES = {
    "bg": "Bulgarian", "bs": "Bosnian", "cs": "Czech", "da": "Danish", "de": "German", "el": "Greek", "en": "English", "es": "Spanish",
    "fi": "Finnish", "fr": "French", "hr": "Croatian", "hu": "Hungarian", "it": "Italian", "ja": "Japanese", "mk": "Macedonian",
    "nl": "Dutch", "no": "Norwegian", "pl": "Polish", "pt": "Portuguese", "ro": "Romanian", "ru": "Russian", "sk": "Slovak",
    "sl": "Slovenian", "sq": "Albanian", "sr": "Serbian", "sv": "Swedish", "tr": "Turkish", "uk": "Ukrainian", "zh": "Chinese",
    UNKNOWN: "a language the agent doesn't recognise",
}  # fmt: skip

# Little words nearly every sentence has. The uncovered languages are here so that they aren't taken for a covered one.
_COMMON = {code: frozenset(words.split()) for code, words in {
    "en": "the and of to is for with your you this are our from in on it be not we or by that as at",
    "de": "der die das und ist nicht mit für auf ein eine einen wir sie zu von im den dem oder bei sind ihre ich auch werden",
    "es": "el la los las de y en que para con una un por su es del se al como más nuestros tu sus o este",
    "hr": "i u na je se za sa od su vaš vaše što šta ili koji koje nije kao da do po iz ne smo naše sve te",
    "fr": "le la les des et est pour avec vous une un dans sur votre nous du de en au ce que qui ou par plus",
    "it": "il di e che per con una un del sono della non vostro la i le in da è si nel gli alla dei",
    "pt": "o os as de e para com uma um não em do da dos você que se por mais seu sua ao na no",
    "nl": "de het een en van voor met niet op zijn u in is te dat je wij onze bij of aan naar",
    "pl": "i w na z się do nie jest dla oraz o od po jak lub że to twoje przez ze są",
    "sl": "in je za na se so ki pri z s v ali ne da po vaš tudi smo od kot vse te",
    "cs": "a v na je se pro s že si jsou z do k o nebo to vaše ve jako i pod od za",
}.items()}  # fmt: skip
_WORD = re.compile(r"[^\W\d_]+")
_NOT_SERBIAN = re.compile(r"[ыэяюйщъьіїєґѓќѕ]")
MIN_WORDS = 40  # less text than this says nothing about the language


def page_language(text: str, declared: str = "") -> str | None:
    """The language code of a page: from its text if that is clear, else what the page declares. None: it doesn't say.

    The text comes first because many sites keep the ``lang="en"`` of the template they were built from.
    """
    code = re.split(r"[-_]", declared.strip().lower(), maxsplit=1)[0]
    if not re.fullmatch(r"[a-z]{2,3}", code) or code == "und":
        code = ""
    words = _WORD.findall(text[:20_000].lower())
    if len(words) < MIN_WORDS:
        letters = "".join(words)
        # Languages written without spaces have few "words" but many letters.
        if sum(ord(c) > 0x2E7F for c in letters) > MIN_WORDS:
            return code if code and code not in COVERED else UNKNOWN
        return code or None
    letters = "".join(words)
    cyrillic = sum("\u0400" <= c <= "\u04ff" for c in letters)
    other = sum(c > "\u024f" for c in letters) - cyrillic
    if other > len(letters) / 2 or (cyrillic > len(letters) / 2 and len(_NOT_SERBIAN.findall(letters)) > len(letters) / 200):
        return code if code and code not in COVERED else UNKNOWN
    if cyrillic > len(letters) / 2:
        words = [w.translate(_LETTERS) for w in words]
    share = sorted(((sum(w in common for w in words) / len(words), lang) for lang, common in _COMMON.items()), reverse=True)
    (best, lang), (second, _) = share[0], share[1]
    if best >= 0.12 and best >= 1.3 * second:
        same = {"hr", "bs", "sr", "sh", "cnr"}
        return code if code in same and lang in same else lang
    return code or UNKNOWN


def language_name(code: str) -> str:
    return _NAMES.get(code, f'"{code}"')


def coverage_note(pages: dict[str, int]) -> str | None:
    """What a report must say if part of the site is in a language these word lists don't cover. ``pages``: code -> pages seen."""
    missing = {c: n for c, n in pages.items() if c not in COVERED}
    if not missing:
        return None
    which = ", ".join(f"{language_name(c)} ({n} page{'s' if n != 1 else ''})" for c, n in sorted(missing.items(), key=lambda x: -x[1]))
    return (f"Part of this site is in a language the agent has no word list for: {which}. It recognises features and risky links by "
            "their words, in English, Bosnian/Croatian/Serbian, German and Spanish. So a check listed as \"not applicable\" may "
            "only mean that the feature wasn't recognised, and a delete, cancel or logout link may not be recognised either: "
            "list those addresses in excluded_paths before the next run.")  # fmt: skip
