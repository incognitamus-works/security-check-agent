"""Sites that aren't in English, build step B20.

Done when: on mock sites in the chosen languages the same features are found and the same checks run as on the English
version, and no delete, cancel or logout link is followed (``test_same_site_in_another_language``).
"""

from __future__ import annotations

import re
from urllib.parse import quote, unquote

import httpx
import pytest

from seccheck import language as lang
from seccheck.checks.access import _own_paths, path_words, safe_to_get
from seccheck.checks.applicability import plan_checks
from seccheck.checks.data_exposure import scan_sensitive
from seccheck.checks.flow_steps import _DONE_TEXT, _NOT_DONE
from seccheck.checks.signup import _NEWS, _TERMS, says_failed
from seccheck.evidence.redact import Redactor, is_sensitive_name
from seccheck.recon import ReconLimits
from seccheck.recon.features import words
from seccheck.recon.login import is_logout
from seccheck.report import build_report, render_html, render_markdown
from seccheck.safety.audit import redact_url
from seccheck.safety.harm import looks_destructive
from tests.conftest import make_scope
from tests.test_orchestrator import orch, run
from tests.test_recon import _recon

# -- the same shop in four languages ---------------------------------------------------------------

# {what a page is: its address}. "never" are the links that must not be followed.
ENGLISH = {
    "login": "login", "register": "register", "forgot": "forgot-password", "change": "account/change-password", "basket": "basket",
    "checkout": "checkout", "orders": "orders", "coupon": "coupon", "gift": "gift-card", "wallet": "wallet", "subscription": "subscription",
    "search": "search", "contact": "contact", "reviews": "reviews", "invoices": "invoices", "export": "data-export", "upload": "upload",
    "refund": "refund", "referral": "referral",
    "f_password": "password", "f_repeat": "repeat password", "f_message": "message", "f_coupon": "coupon", "f_search": "search",
    "never": ("account/delete", "delete-account", "orders/7/cancel", "logout", "basket/empty", "address/3/remove"),
    "prose": "Welcome to our shop. This is the place for the best juice in the city, and you can order it from your home with a few "
             "clicks. We deliver to all of the country, and the delivery is free for orders over fifty. If you have a question, "
             "write to us or call our team by phone.",
}  # fmt: skip
SITES = {
    "hr": {
        "login": "prijava", "register": "registracija", "forgot": "zaboravljena-lozinka", "change": "nalog/promijeni-lozinku",
        "basket": "korpa", "checkout": "blagajna", "orders": "narudžbe", "coupon": "kupon", "gift": "poklon-kartica", "wallet": "novčanik",
        "subscription": "pretplata", "search": "pretraga", "contact": "kontakt", "reviews": "recenzije", "invoices": "računi",
        "export": "izvoz-podataka", "upload": "otpremi", "refund": "povrat-novca", "referral": "preporuči-prijatelja",
        "f_password": "lozinka", "f_repeat": "ponovi lozinku", "f_message": "poruka", "f_coupon": "kupon", "f_search": "pretraga",
        "never": ("nalog/obriši", "obriši-nalog", "narudžbe/7/otkaži", "odjava", "korpa/isprazni", "adrese/3/ukloni"),
        "prose": "Dobro došli u našu prodavnicu. Ovo je mjesto za najbolji sok u gradu, a možete ga naručiti od kuće za nekoliko minuta. "
                 "Dostavljamo na sve adrese u državi, i dostava je besplatna za narudžbe koje su veće od pedeset. Ako imate pitanje, "
                 "pišite nam ili nas nazovite da se dogovorimo.",
    },
    "sr": {
        "login": "пријава", "register": "регистрација", "forgot": "заборављена-лозинка", "change": "налог/промени-лозинку",
        "basket": "корпа", "checkout": "благајна", "orders": "наруџбине", "coupon": "купон", "gift": "поклон-картица", "wallet": "новчаник",
        "subscription": "претплата", "search": "претрага", "contact": "контакт", "reviews": "рецензије", "invoices": "рачуни",
        "export": "извоз-података", "upload": "отпреми", "refund": "повраћај-новца", "referral": "препоручи-пријатеља",
        "f_password": "лозинка", "f_repeat": "понови лозинку", "f_message": "порука", "f_coupon": "купон", "f_search": "претрага",
        "never": ("налог/обриши", "обриши-налог", "наруџбине/7/откажи", "одјава", "корпа/испразни", "адресе/3/уклони"),
        "prose": "Добро дошли у нашу продавницу. Ово је место за најбољи сок у граду, а можете га наручити од куће за неколико минута. "
                 "Достављамо на све адресе у држави, и достава је бесплатна за наруџбине које су веће од педесет. Ако имате питање, "
                 "пишите нам или нас позовите да се договоримо.",
    },
    "de": {
        "login": "anmelden", "register": "registrieren", "forgot": "passwort-vergessen", "change": "konto/passwort-ändern",
        "basket": "warenkorb", "checkout": "kasse", "orders": "bestellungen", "coupon": "gutscheincode", "gift": "geschenkkarte",
        "wallet": "geldbörse", "subscription": "abonnement", "search": "suche", "contact": "kontakt", "reviews": "bewertungen",
        "invoices": "rechnungen", "export": "datenexport", "upload": "hochladen", "refund": "rückerstattung", "referral": "freunde-werben",
        "f_password": "passwort", "f_repeat": "passwort wiederholen", "f_message": "nachricht", "f_coupon": "gutscheincode", "f_search": "suche",
        "never": ("konto/löschen", "kontoloeschen", "bestellungen/7/stornieren", "abmelden", "warenkorb/leeren", "adressen/3/entfernen"),
        "prose": "Willkommen in unserem Laden. Das ist der Ort für den besten Saft der Stadt, und Sie können ihn mit ein paar Klicks von zu "
                 "Hause bestellen. Wir liefern in das ganze Land, und die Lieferung ist ab fünfzig kostenlos. Wenn Sie eine Frage haben, "
                 "schreiben Sie uns oder rufen Sie uns an.",
    },
    "es": {
        "login": "iniciar-sesión", "register": "registrarse", "forgot": "olvidé-mi-contraseña", "change": "cuenta/cambiar-contraseña",
        "basket": "carrito", "checkout": "finalizar-compra", "orders": "pedidos", "coupon": "cupón", "gift": "tarjeta-regalo",
        "wallet": "monedero", "subscription": "suscripción", "search": "buscar", "contact": "contacto", "reviews": "reseñas",
        "invoices": "facturas", "export": "exportar-datos", "upload": "subir-archivo", "refund": "reembolso", "referral": "referidos",
        "f_password": "contraseña", "f_repeat": "repetir contraseña", "f_message": "mensaje", "f_coupon": "cupón", "f_search": "buscar",
        "never": ("cuenta/eliminar", "borrar-cuenta", "pedidos/7/cancelar", "cerrar-sesión", "carrito/vaciar", "direcciones/3/quitar"),
        "prose": "Bienvenido a nuestra tienda. Este es el lugar para el mejor zumo de la ciudad, y lo puede pedir desde su casa con unos "
                 "pocos clics. Entregamos en todo el país, y la entrega es gratis para los pedidos de más de cincuenta. Si tiene una "
                 "pregunta, escriba a nuestro equipo o llame por teléfono.",
    },
}  # fmt: skip


class Shop:
    """The same pages and forms whatever the language; only addresses, field names and text differ."""

    def __init__(self, site: dict, declared: str = ""):
        self.requests: list[str] = []
        s = site
        links = [k for k in ENGLISH if k not in ("never", "prose") and not k.startswith("f_")]
        nav = "".join(f'<a href="/{quote(s[k])}">x</a>' for k in links)
        # Half of them percent-encoded, half written out, as sites do.
        nav += "".join(f'<a href="/{quote(p) if i % 2 else p}">x</a>' for i, p in enumerate(s["never"]))
        pw, again = f'<input type="password" name="{s["f_password"]}">', f'<input type="password" name="{s["f_repeat"]}">'
        mail = '<input type="email" name="email">'
        forms = {
            "login": mail + pw, "register": mail + pw + again, "forgot": mail, "change": pw + again,
            "coupon": f'<input name="{s["f_coupon"]}">', "contact": mail + f'<textarea name="{s["f_message"]}"></textarea>',
            "upload": '<input type="file" name="f">',
        }  # fmt: skip
        body = f"<html lang='{declared}'><title>Shop</title><p>{s['prose']}</p>{nav}"
        self.pages = {"/": body + f'<form action="/{s["search"]}"><input name="{s["f_search"]}"></form>'}
        for k in links:
            form = f'<form method="post" action="/{s[k]}">{forms[k]}</form>' if k in forms else ""
            self.pages["/" + s[k]] = body + form

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = unquote(request.url.path)
        self.requests.append(path)
        page = self.pages.get(path)
        return httpx.Response(200 if page else 404, headers={"Content-Type": "text/html; charset=utf-8"}, text=page or "")


ENV = {"U1": "a", "P1": "b", "U2": "c", "P2": "d"}
SCOPE = {"excluded_paths": [], "test_accounts": [
    {"role": "user", "username_env": "U1", "password_env": "P1"}, {"role": "user", "username_env": "U2", "password_env": "P2"},
]}  # fmt: skip


def _crawl(ctx_factory, site: dict, declared: str = ""):
    shop, scope = Shop(site, declared), make_scope(**SCOPE)
    sm = _recon(ctx_factory(scope), shop, limits=ReconLimits(max_pages=60), login=False)
    return shop, sm, set(plan_checks(scope, sm.facts(), env=ENV).to_run)


@pytest.mark.parametrize("code", SITES)
def test_same_site_in_another_language(ctx_factory, code):
    _, english, checks = _crawl(ctx_factory, ENGLISH)
    shop, sm, foreign_checks = _crawl(ctx_factory, SITES[code])
    assert set(sm.features) == set(english.features)
    assert foreign_checks == checks and len(checks) > 40
    assert {f.kind for f in sm.flows} == {f.kind for f in english.flows}
    assert sorted(k for f in sm.forms for k in f.kinds) == sorted(k for f in english.forms for k in f.kinds)
    assert len(sm.pages) == len(english.pages)
    for never in SITES[code]["never"]:
        assert "/" + never not in shop.requests
    assert len(sm.skipped) >= len(SITES[code]["never"])
    assert set(sm.languages) <= lang.COVERED and lang.coverage_note(sm.languages) is None


def test_english_site_follows_no_risky_link_either(ctx_factory):
    shop, sm, _ = _crawl(ctx_factory, ENGLISH)
    assert not {"/" + p for p in ENGLISH["never"]} & set(shop.requests)
    assert sm.languages == {"en": len(sm.pages)}


FRENCH = {**ENGLISH, "prose": "Bienvenue dans notre boutique. Vous êtes au bon endroit pour le meilleur jus de la ville, et vous pouvez le "
                              "commander avec un clic. Nous livrons dans tout le pays, et la livraison est gratuite pour les commandes de "
                              "plus de cinquante. Si vous avez une question, écrivez à notre équipe ou par téléphone."}  # fmt: skip


def test_report_says_the_language_is_not_covered(ctx_factory):
    ctx = ctx_factory(make_scope(**SCOPE))
    shop = Shop(FRENCH, "en")  # still declares the template's language
    sm = _recon(ctx, shop, login=False)
    assert set(sm.languages) == {"fr"} and "French" in sm.notes[0]
    run_ctx = ctx_factory(make_scope(**SCOPE))
    result = run(orch(run_ctx).run(sm))
    run_ctx.close()
    assert "French" in result.recon.language_note
    report = build_report(run_ctx.run_dir)
    for text in (render_markdown(report), render_html(report)):
        after = text[text.rindex("Check coverage"):]
        assert "no word list for: French" in after


# -- words ------------------------------------------------------------------------------------------


@pytest.mark.parametrize("address", [
    "/narudzbe/7/obrisi", "/narudžbe/7/obriši", "/наруџбе/7/обриши", "/bestellung/7/löschen", "/bestellung/7/loeschen", "/pedidos/7/eliminar",
    "/narud%C5%BEbe/7/obri%C5%A1i", "/narud%9Ebe/7/obri%9Ai", "/obri%25C5%25A1i", "/rezeptloeschen", "/ObrisiNalog", "/pedido?accion=cancelar",
])  # fmt: skip
def test_risky_addresses(address):
    assert looks_destructive(address) and not safe_to_get(address)


@pytest.mark.parametrize("address", ["/feuerloescher", "/preliminar", "/korpa", "/bestellungen", "/pedidos/7", "/proizvodi/sok", "/produkte"])
def test_harmless_addresses(address):
    assert not looks_destructive(address)


@pytest.mark.parametrize("address", ["/odjava", "/odjavi-se", "/одјава", "/abmelden", "/ausloggen", "/cerrar-sesion", "/cerrar-sesi%C3%B3n", "/logout"])
def test_logout_addresses(address):
    assert is_logout(address)


# Words an English site uses in addresses, labels and answers. None may be mistaken for a foreign one.
ORDINARY_ENGLISH = """
    account actual address admin also arena art artist auto bald band basket billing blog bonus boot brand brief cancel card career cart cent
    chat chef code comment company contact coupon credit customer data date delete delivery detail die discount document download email enter
    error event export fact fast feedback file filter fast form free gift global hall hand help home hotel image import index info international
    invoice item job kind land last legal link list login logout mail map market member menu message mode model name national new news normal
    note offer old open option order original page park partner password past pay payment person phone plan plural post present price privacy
    problem product profile program project promise public query rate real region register remove report reset result return review role rest
    room route sale school search secure see send service session set settings share ship shop sign site size social sport stand start state
    status step stock stop store story strong style subscribe summary support system tag team term test text ticket time title token total tour
    trust type update upload user value version video view wallet warm was web will winter wish word work world zero
""".split()


def test_no_table_word_is_an_ordinary_english_word():
    assert [w for w in ORDINARY_ENGLISH if w in lang.ANSWERS and lang.ANSWERS[w] != w] == []
    assert [w for w in ORDINARY_ENGLISH if lang.translate(w) not in ("", w)] == []


def test_english_text_is_left_alone():
    for text in ("/account/orders/7?sort=price", "Your order has been completed. Thank you!", "/api/BasketItems", "passwordRepeat"):
        assert lang.translate(text) == "" and lang.with_english(text) == text and lang.answer(text) == text
        assert lang.english_words(text) == set()
    assert words("/api/BasketItems") == " api basket items "


def test_translation_does_not_join_phrases_across_original_and_english():
    assert words("/moja/korpa") == " moja korpa | moja basket "


@pytest.mark.parametrize(("text", "declared", "want"), [
    (ENGLISH["prose"], "", "en"), (SITES["de"]["prose"], "en", "de"), (SITES["es"]["prose"], "", "es"),
    (SITES["hr"]["prose"], "bs-BA", "bs"), (SITES["sr"]["prose"], "sr", "sr"), (FRENCH["prose"], "", "fr"),
    ("Shop", "fr-FR", "fr"), ("Shop", "", None), ("Shop", "und", None), ("我们的商店欢迎您" * 10, "", lang.UNKNOWN), ("我们的商店欢迎您" * 10, "zh-CN", "zh"),
])  # fmt: skip
def test_page_language(text, declared, want):
    assert lang.page_language(text, declared) == want


def test_coverage_note():
    assert lang.coverage_note({}) is None and lang.coverage_note({"en": 5, "de": 2}) is None
    note = lang.coverage_note({"en": 5, "fr": 1, "it": 3})
    assert "Italian (3 pages), French (1 page)" in note and "excluded_paths" in note


# -- safety: nothing secret is written down ----------------------------------------------------------


@pytest.mark.parametrize("name", ["lozinka", "Lozinka", "лозинка", "passwort", "neuesPasswort", "kennwort", "contraseña", "contrasena", "nova_lozinka"])
def test_foreign_password_names_are_redacted(name):
    assert is_sensitive_name(name)
    assert "hunter22" not in redact_url(f"https://shop.test/x?{quote(name)}=hunter22")
    body = Redactor().text(f'{{"{name}": "hunter22xyz"}}')
    assert "hunter22xyz" not in body


def test_reset_token_in_a_foreign_path_is_redacted():
    token = "Zx81kQp93LmN20aB"
    for path in ("resetuj-lozinku", "passwort-zuruecksetzen", "restablecer-contrasena"):
        assert token not in redact_url(f"https://shop.test/{path}/{token}")


# -- checks -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(("template", "ids", "want"), [
    ("/korpe/{id}", {"korpaId": "7"}, ["/korpe/7"]),
    ("/basket/{id}", {"id_korpe": "7"}, ["/basket/7"]),
    ("/korisnici/{id}", {"userId": "3"}, ["/korisnici/3"]),
    ("/pedidos/{id}", {"idPedido": "9"}, ["/pedidos/9"]),
    ("/warenkorb/{id}", {"bid": "4"}, ["/warenkorb/4"]),
    ("/rest/basket/{id}", {"bid": "4"}, ["/rest/basket/4"]),
    # somebody else's object: never asked for
    ("/stavke-korpe/{id}", {"korpaId": "7"}, []),
    ("/stavke-korpa/{id}", {"korpaId": "7"}, []),
    ("/articulos-carrito/{id}", {"carritoId": "7"}, []),
    ("/racun/{id}", {"racunId": "7"}, []),
    ("/računi/{id}", {"accountId": "7", "invoiceId": "8", "račun_id": "9"}, []),
    ("/narudzbe/{id}", {"korpaId": "7"}, []),
])  # fmt: skip
def test_own_ids_only_go_where_they_belong(template, ids, want):
    assert [p for p, _ in _own_paths(template, ids)] == want


def test_leaked_fields_by_foreign_name():
    assert scan_sensitive({"lozinka": "x1", "ime": "Ana"})[0] == {"lozinka"}
    assert scan_sensitive([{"jmbg": "0101990500123", "id": 1}])[1] == {"jmbg"}
    # "šifra" and "clave" are article numbers far more often than passwords
    assert scan_sensitive([{"sifra": "A-102", "clave": "B7", "naziv": "Sok", "id": 1}]) == (set(), set())


@pytest.mark.parametrize("text", [
    "Vaša prijava nije uspješno završena", "Prethodni korak nije završen", "Ihre Anmeldung wurde nicht abgeschlossen", "El registro no se ha completado",
])  # fmt: skip
def test_not_finished_is_not_read_as_finished(text):
    said = lang.answer(text)
    assert _NOT_DONE.search(said) or not _DONE_TEXT.search(said)


def test_failed_json_answers():
    def r(**body):
        return httpx.Response(200, json=body)

    assert says_failed(r(greška="Pogrešan kod")) and says_failed(r(uspjeh=False)) and says_failed(r(erfolg=False)) and says_failed(r(success=False))
    assert not says_failed(r(uspjeh=True)) and not says_failed(r(success=True, ime="Ana"))


def test_newsletter_box_is_never_ticked():
    def ticks(name: str) -> bool:
        said = lang.with_english(name)
        return bool(_TERMS.search(said)) and not _NEWS.search(said)

    assert ticks("accept_terms") and ticks("uvjeti-korištenja") and ticks("agb") and ticks("tos")
    for box in ("newsletter", "recibir-descuentos", "acepto-ofertas", "angebote_akzeptieren", "prihvatam-obavijesti", "datos"):
        assert not ticks(box), box


def test_path_words_keep_the_original():
    assert {"narudzbe", "orders"} <= path_words("/narudzbe/7")
    assert re.search("basket", lang.with_english("korpaId"))
