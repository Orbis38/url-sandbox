"""Phishing heuristics: the false positives seen in practice, and the true positives kept."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'box'))
from heuristics import assess, site_of, detect_brands, clickfix_lure  # noqa: E402

LOGIN = {'has_password': True, 'password_count': 1, 'has_credentials': True}


def page(url, final=None, title='', text='', dom=None, forms=()):
    data = dict(dom or {}, body_sample=text, forms=[{'action': a, 'method': 'POST'} for a in forms])
    return assess(url, final or url, title, data)


# --- brands ------------------------------------------------------------------------------

@pytest.mark.parametrize('text', [
    'META refresh demo', 'metadata of the file', 'user groups and backups', 'pineapple juice',
    'cups of tea', 'adobes and bricks', 'Apple pie recipe', 'the meta description tag'])
def test_ordinary_words_are_not_brands(text):
    assert detect_brands(text) == []


@pytest.mark.parametrize('text,brand', [
    ('Sign in to your Microsoft account', 'Microsoft'), ('Your UPS parcel is waiting', 'UPS'),
    ('Verify your Apple ID', 'Apple'), ('Log in with Facebook', 'Meta'), ('Poste Italiane - BancoPosta', 'Poste Italiane'),
    ('DHL Express shipment', 'DHL'), ('PAYPAL security check', 'PayPal')])
def test_brands_are_recognised(text, brand):
    assert brand in detect_brands(text)


def test_brand_mentioned_by_an_article_is_not_a_mismatch():
    result = page('https://news.example/tech', title='Tech news', text='Microsoft and Google announced...')
    assert result['detected_brands'] == ['Microsoft', 'Google']
    assert 'brand_domain_mismatch' not in result['threat_indicators']


def test_brand_login_on_a_foreign_domain_is_a_mismatch():
    result = page('https://secure-login.example/o365', title='Sign in', text='Microsoft account sign in', dom=LOGIN)
    assert result['mismatched_brands'] == ['Microsoft']
    assert 'brand_domain_mismatch' in result['threat_indicators']


def test_brand_in_the_title_counts_without_a_form():
    assert page('https://paypa1-help.example/', title='PayPal - Account limited')['brand_domain_mismatch']


@pytest.mark.parametrize('url,text', [
    ('https://login.microsoftonline.com/x', 'Microsoft account'), ('https://www.amazon.de/ap/signin', 'Amazon'),
    ('https://www.amazon.co.uk/ap/signin', 'Amazon'), ('https://accounts.google.fr/', 'Google Account'),
    ('https://www.paypal.com/signin', 'PayPal'), ('https://www.dhl.de/de/privatkunden.html', 'DHL Paket'),
    ('https://www.facebook.com/login', 'Log in to Facebook'), ('https://appleid.apple.com/', 'Apple ID')])
def test_brand_on_its_own_domains_is_not_a_mismatch(url, text):
    result = page(url, title='Sign in', text=text, dom=LOGIN)
    assert result['detected_brands']
    assert result['mismatched_brands'] == []


@pytest.mark.parametrize('url', ['https://paypal.com.secure-check.example/', 'https://amazon-verify.example/',
                                 'https://microsoft.login.example.co.uk/'])
def test_lookalike_domains_stay_mismatches(url):
    assert page(url, title='Sign in', text='PayPal Amazon Microsoft', dom=LOGIN)['brand_domain_mismatch']


# --- redirects ---------------------------------------------------------------------------

@pytest.mark.parametrize('final', ['https://example.com/', 'https://example.com#top', 'http://example.com:80',
                                   'https://EXAMPLE.com'])
def test_same_page_is_not_a_redirect(final):
    result = page('https://example.com', final)
    assert result['redirected'] is False and 'cross_domain_redirect' not in result['threat_indicators']


@pytest.mark.parametrize('final', ['https://www.example.com/home', 'https://example.com/login',
                                   'https://example.com/', 'https://shop.example.co.uk/'])
def test_same_site_redirect_is_not_cross_domain(final):
    result = page('http://example.com/start' if 'co.uk' not in final else 'https://example.co.uk', final)
    assert result['redirected'] is True
    assert 'cross_domain_redirect' not in result['threat_indicators']


def test_cross_site_redirect_is_reported():
    result = page('https://bit.example/abc', 'https://phish.example.net/login')
    assert result['cross_domain_redirect'] and 'cross_domain_redirect' in result['threat_indicators']


@pytest.mark.parametrize('host,site', [('login.example.com', 'example.com'), ('www.example.co.uk', 'example.co.uk'),
                                       ('192.0.2.1', '192.0.2.1'), ('localhost', 'localhost')])
def test_site_of(host, site):
    assert site_of(host) == site


# --- forms -------------------------------------------------------------------------------

def test_form_posting_to_a_subdomain_of_the_same_site_is_fine():
    result = page('https://www.example.com/', forms=['https://accounts.example.com/login', '/search'])
    assert 'cross_domain_form_submission' not in result['threat_indicators']


@pytest.mark.parametrize('action', ['https://collector.example.net/p.php', '//collector.example.net/p.php'])
def test_form_posting_elsewhere_is_reported(action):
    assert 'cross_domain_form_submission' in page('https://www.example.com/', forms=[action])['threat_indicators']


def test_relative_and_javascript_actions_are_not_foreign():
    result = page('https://www.example.com/', forms=['login.php', 'javascript:void(0)', '#'])
    assert 'cross_domain_form_submission' not in result['threat_indicators']


# --- ClickFix ----------------------------------------------------------------------------

@pytest.mark.parametrize('text', ['Install PowerShell 7 on Linux', 'Use the cmd prompt to list files',
                                  'Press Ctrl + V to paste'])
def test_mentions_are_not_clickfix(text):
    assert not clickfix_lure(text)


@pytest.mark.parametrize('text', ['Press Windows + R, then press Ctrl + V and Enter',
                                  'Verify you are human: Win+R, paste and press Enter in PowerShell',
                                  'Premi il tasto Windows + R e incolla con CTRL+V'])
def test_clickfix_instructions_are_reported(text):
    assert clickfix_lure(text)


def test_punycode_label_only():
    assert page('https://xn--pypal-4ve.com/')['is_punycode']
    assert not page('https://example.com/xn--path')['is_punycode']
