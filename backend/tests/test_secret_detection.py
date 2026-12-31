"""Hard-coded credentials: real values are reported, names, labels, templates and bare PEM headers are not."""
import pytest
from assessment.scoring import classify_exposure
from scanner.crypto_detector import scan_file

BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKB"


def secrets(name, text):
    return [f for f in scan_file(name, text) if f["algorithm"] == "Hardcoded Secret"]


@pytest.mark.parametrize("name,text", [
    ("Tmdb.cs", 'public const string ApiKey = "4219e299c89411838049ab0dab19ebd5";'),
    ("a.py", 'password = "S3cure!pass"'), ("a.py", 'password = "pass(word);1"'), ("a.py", 'key = "AKIAABCDEFGHIJKLMNOP"'),
    ("a.py", f'KEY = """-----BEGIN PRIVATE KEY-----\n{BODY}\n"""'), ("a.java", f'String k = "-----BEGIN RSA PRIVATE KEY-----" +\n "{BODY}";'),
    ("app.env", "API_KEY=DEMO_SECRET_VALUE_12345"),
])
def test_credential_values_are_reported(name, text):
    found = secrets(name, text)
    assert len(found) == 1 and found[0]["severity"] == "CRITICAL" and classify_exposure(found[0]) == "exposed_secret"


@pytest.mark.parametrize("name,text", [
    ("Pem.java", 'String BEGIN = "-----BEGIN PRIVATE KEY-----";'), ("a.yml", 'DB_PASSWORD: "${{ secrets.DB_PASSWORD }}"'),
    ("a.rb", 'password = "#{password}#{klass.pepper}"'), ("Url.java", 'String u = P + "&access_token=" + accessToken + "&key=" + k;'),
    ("m.php", "$smtpPassword = '********';"), ("a.py", 'password = "changeme"'), ("app.env", "API_KEY=${API_KEY_FROM_VAULT}"),
])
def test_templates_placeholders_and_markers_are_not_reported(name, text):
    assert secrets(name, text) == []


@pytest.mark.parametrize("name,text", [
    ("Messages.java", 'String RESET_PASSWORD = "resetPasswordMessage";'), ("a.py", 'password = "correcthorsebattery"'),
    ("tests/test_login.py", 'password = "S3cure!pass"'), ("src/LoginTest.java", 'String password = "S3cure!pass";'),
])
def test_uncertain_values_stay_visible_without_affecting_the_score(name, text):
    found = secrets(name, text)
    assert len(found) == 1 and found[0]["severity"] == "LOW" and found[0]["confidence"] == "LOW"
    assert not found[0]["is_weak"] and classify_exposure(found[0]) is None
