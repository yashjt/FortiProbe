"""Views for the monitorWeb app.

Only scan websites you own or have written permission to test.
"""
import errno
import ipaddress
import platform
import re
import secrets
import socket
import string
import subprocess
import time
from functools import wraps
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.hashers import check_password, identify_hasher, make_password
from django.core.exceptions import ValidationError
from django.core.mail import send_mail
from django.core.validators import URLValidator, validate_email
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.views.decorators.http import require_POST

from .forms import CSFScannerForm, ScanForm, WebsiteForm
from .models import (
    Admin1,
    Contact,
    CSFScannerResult,
    Customer,
    PingResult,
    ScannedURL,
    ScannedWebsite,
    ShortenedURL,
    SQLInjectionScanResult,
    Vulnerability,
    Website,
    WebsiteTraffic,
)


# ---------------------------------------------------------------------------
# Settings and constants
# ---------------------------------------------------------------------------

REQUEST_TIMEOUT = 10  # seconds; without this one slow site hangs the server
USER_AGENT = "WebSiteSecurity-Scanner/1.0"

# Set SCANNER_ALLOW_PRIVATE_TARGETS = True in settings.py to scan your own
# localhost / LAN test sites. Off by default so the server can't be used to
# probe its own network (SSRF).
ALLOW_PRIVATE_TARGETS = getattr(settings, "SCANNER_ALLOW_PRIVATE_TARGETS", False)

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
    1433, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 27017,
]
PORT_TIMEOUT = 0.5

MAX_FORMS_PER_SCAN = 10
MAX_FIELDS_PER_FORM = 10

# Database error messages that show user input reached a SQL query unescaped
SQL_ERROR_SIGNATURES = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysql_fetch",
    "supplied argument is not a valid mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "syntax error at or near",
    "pg_query()",
    "sqlite3.operationalerror",
    "sqlstate[",
    "ora-01756",
    "microsoft ole db provider for sql server",
]

# Removed the "'; DROP TABLE users--" payload: on a vulnerable site it would
# actually delete data.
SQL_FORM_PAYLOADS = ["' OR '1'='1", "1' OR '1'='1' --", "1' OR '1'='1' #", "' OR 'a'='a"]

SQL_URL_PAYLOADS = [
    "'",
    "' OR '1'='1",
    "' OR 'a'='a",
    "' OR '1'='1' --",
    "' OR '1'='1' #",
    "' OR '1'='1'/*",
    "admin' --",
    "admin' #",
]

CSRF_TOKEN_HINTS = ("csrf", "xsrf", "authenticity_token", "requestverificationtoken", "_token", "nonce")

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
SHORT_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{3,10}$")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_session():
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    return session


def fetch(url, session=None, method="get", **kwargs):
    """requests wrapper that always has a timeout and our User-Agent."""
    kwargs.setdefault("timeout", REQUEST_TIMEOUT)
    if session is None:
        kwargs.setdefault("headers", {"User-Agent": USER_AGENT})
        return requests.request(method, url, **kwargs)
    return session.request(method, url, **kwargs)


def normalize_url(raw):
    """Add http:// when missing and validate. Returns None if invalid."""
    raw = (raw or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    try:
        URLValidator(schemes=["http", "https"])(raw)
    except ValidationError:
        return None
    return raw


def target_error(url_or_host):
    """Return an error message if the target can't or shouldn't be scanned."""
    host = urlparse(url_or_host).hostname if "://" in url_or_host else url_or_host
    if not host:
        return "Enter a valid website address."
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return f"Couldn't find a server for {host}. Check the spelling."
    if ALLOW_PRIVATE_TARGETS:
        return None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global:
            return f"{host} points to a private or local address, so it can't be scanned."
    return None


def prepare_target(raw):
    """Normalize and check a URL from a form. Returns (url, error)."""
    url = normalize_url(raw)
    if not url:
        return None, "Enter a valid web address, like https://example.com."
    error = target_error(url)
    return (None, error) if error else (url, None)


def hostname_from(raw):
    url = normalize_url(raw)
    return urlparse(url).hostname if url else None


def password_matches(account, raw_password):
    """Check a password; upgrade old plain-text passwords to a hash on success."""
    stored = account.password or ""
    try:
        identify_hasher(stored)
    except ValueError:
        # Saved before hashing was added
        if raw_password and constant_time_compare(stored, raw_password):
            account.password = make_password(raw_password)
            account.save(update_fields=["password"])
            return True
        return False
    return check_password(raw_password, stored)


def customer_required(view):
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if "cid" in request.session or "aid" in request.session:
            return view(request, *args, **kwargs)
        messages.info(request, "Log in to use the scanners.")
        return redirect("login")
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if "aid" in request.session:
            return view(request, *args, **kwargs)
        messages.info(request, "Log in as an admin to see that page.")
        return redirect("AdminDashboard")
    return wrapper


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------

def login(request):
    if request.method == "POST":
        email = request.POST.get("email", "").strip()
        password = request.POST.get("password", "")
        customer = Customer.objects.filter(email__iexact=email).first()
        if customer and password_matches(customer, password):
            request.session.cycle_key()  # prevents session fixation
            request.session["cid"] = customer.customer_id
            return redirect("user_page")
        messages.error(request, "That email and password don't match an account.")
    return render(request, "HomePage/login.html")


def Adminlogin(request):
    if request.method == "POST":
        name = request.POST.get("email", "").strip()
        password = request.POST.get("password", "")
        admin = Admin1.objects.filter(admin_name=name).first()
        if admin and password_matches(admin, password):
            request.session.cycle_key()
            request.session["aid"] = admin.admin_id
            return redirect("website_list")
        messages.error(request, "That name and password don't match an admin account.")
    return render(request, "AdminPage/Admin_login.html")


def logout_view(request):
    request.session.flush()
    return redirect("index")


def register(request):
    if request.method == "POST":
        name = request.POST.get("name", "").strip()
        email = request.POST.get("email", "").strip().lower()
        password = request.POST.get("password", "")

        errors = []
        if not name:
            errors.append("Enter your name.")
        try:
            validate_email(email)
        except ValidationError:
            errors.append("Enter a valid email address.")
        if len(password) < 8:
            errors.append("Use a password with at least 8 characters.")
        if Customer.objects.filter(email__iexact=email).exists():
            errors.append("An account with that email already exists. Log in instead.")

        if errors:
            for error in errors:
                messages.error(request, error)
            return render(request, "HomePage/registration.html")

        Customer.objects.create(name=name, email=email, password=make_password(password))
        messages.success(request, "Account created. Log in to continue.")
        return redirect("login")

    return render(request, "HomePage/registration.html")


def user_page(request):
    if "cid" in request.session and Customer.objects.filter(customer_id=request.session["cid"]).exists():
        return redirect("monitor_website")
    return redirect("login")


# ---------------------------------------------------------------------------
# Public pages
# ---------------------------------------------------------------------------

def index(request):
    return render(request, "HomePage/HomePage.html")


def about(request):
    return render(request, "HomePage/about.html")


def info(request):
    return render(request, "HomePage/info.html")


def contact(request):
    if request.method == "POST":
        name = request.POST.get("name", "").strip()
        email = request.POST.get("email", "").strip()
        content = request.POST.get("content", "").strip()

        if not (name and email and content):
            messages.error(request, "Fill in your name, email and message.")
            return render(request, "HomePage/contact.html")

        Contact.objects.create(name=name, email=email, content=content)
        try:
            send_mail(
                "New contact form submission",
                f"Name: {name}\nEmail: {email}\nMessage: {content}",
                getattr(settings, "CONTACT_FROM_EMAIL", "yashjt080@gmail.com"),
                getattr(settings, "CONTACT_RECIPIENTS", ["yashtfp@gmail.com"]),
                fail_silently=False,
            )
            messages.success(request, "Thanks, your message was sent.")
        except Exception:
            # Message is saved in the Contact table even if email isn't set up
            messages.warning(request, "Your message was saved, but the email notification couldn't be sent.")
        return redirect("contact")  # avoids re-sending on page refresh

    return render(request, "HomePage/contact.html")


# ---------------------------------------------------------------------------
# Monitoring and ping
# ---------------------------------------------------------------------------

@customer_required
def home(request):
    websites = WebsiteTraffic.objects.all()
    return render(request, "home.html", {"websites": websites})


@customer_required
def add_website(request):
    if request.method == "POST":
        url, error = prepare_target(request.POST.get("url"))
        if error:
            messages.error(request, error)
            return redirect("home")
        try:
            response = fetch(url)
            if response.status_code == 200:
                website, _ = WebsiteTraffic.objects.get_or_create(url=url)
                website.visits += 1
                website.last_checked = timezone.now()
                website.save()
            else:
                messages.error(request, f"{url} returned status {response.status_code}.")
        except requests.RequestException as exc:
            messages.error(request, f"Couldn't reach {url}: {exc}")
    return redirect("home")


@customer_required
def ping_website(request):
    if request.method == "POST":
        url, error = prepare_target(request.POST.get("url"))
        if error:
            messages.error(request, error)
            return redirect("ping_results")
        try:
            ip_address = socket.gethostbyname(urlparse(url).hostname)
        except socket.gaierror:
            ip_address = None
        try:
            is_online = fetch(url).status_code == 200
        except requests.RequestException:
            is_online = False
        PingResult.objects.create(website_url=url, ip_address=ip_address, is_online=is_online)
    return redirect("ping_results")


@customer_required
def ping_results(request):
    results = PingResult.objects.order_by("-timestamp")[:10]
    return render(request, "ping.html", {"ping_results": results})


@customer_required
def ping_url(request):
    if request.method != "POST":
        return render(request, "pingCommand.html")

    raw = request.POST.get("url", "")
    url, error = prepare_target(raw)
    if error:
        return render(request, "error.html", {"url": raw, "error_message": error})
    try:
        ip_address = socket.gethostbyname(urlparse(url).hostname)
        response = fetch(url)
        if response.status_code == 200:
            response_time = response.elapsed.total_seconds() * 1000
            return render(request, "result.html", {
                "url": url, "ip_address": ip_address, "response_time": round(response_time, 1),
            })
        error = f"Received status code {response.status_code}"
    except (requests.RequestException, socket.gaierror) as exc:
        error = str(exc)
    return render(request, "error.html", {"url": url, "error_message": error})


@customer_required
def ping_scanner(request):
    if request.method != "POST":
        return render(request, "ping/ping_form.html")

    raw = request.POST.get("url", "")
    host = hostname_from(raw)
    if not host or not HOSTNAME_RE.match(host):
        result = "Error: enter a valid domain name or IP address."
    elif (error := target_error(host)):
        result = f"Error: {error}"
    else:
        count_flag = "-n" if platform.system() == "Windows" else "-c"
        try:
            # host is validated above, so it can't inject ping options
            proc = subprocess.run(
                ["ping", count_flag, "4", host],
                capture_output=True, text=True, timeout=20,
            )
            output = proc.stdout
            times = [float(t) for t in re.findall(r"time[=<]([\d.]+)\s*ms", output)]
            ip_match = re.search(r"\d{1,3}(?:\.\d{1,3}){3}", output)
            if proc.returncode != 0 or not times:
                result = f"Error: {host} didn't reply to ping. Many servers block ping, so this doesn't always mean the site is down."
            else:
                avg = sum(times) / len(times)
                ip_text = ip_match.group() if ip_match else "unknown"
                result = f"Success: {host} is reachable.\nIP Address: {ip_text}\nAverage Ping Time: {avg:.2f} ms"
        except subprocess.TimeoutExpired:
            result = f"Error: ping to {host} timed out."
        except FileNotFoundError:
            result = "Error: the ping command isn't available on this server."

    return render(request, "ping/ping_result.html", {"url": raw, "result": result})


@customer_required
def website_monitoring(request):
    form = WebsiteForm()

    if request.method == "POST":
        if "url" in request.POST:
            form = WebsiteForm(request.POST)
            if form.is_valid():
                url = form.cleaned_data["url"]
                error = target_error(url)
                if error:
                    form.add_error("url", error)
                else:
                    try:
                        start = time.perf_counter()
                        response = fetch(url)
                        status_code = response.status_code
                        response_time = time.perf_counter() - start
                    except requests.RequestException:
                        status_code = None
                        response_time = None
                    Website.objects.create(url=url, status_code=status_code, response_time=response_time)

        url_to_ping = request.POST.get("url_to_ping")
        if url_to_ping:
            url, error = prepare_target(url_to_ping)
            if error:
                messages.error(request, error)
            else:
                try:
                    is_online = fetch(url).status_code == 200
                except requests.RequestException:
                    is_online = False
                PingResult.objects.create(website_url=url, is_online=is_online)

    delete_url = request.GET.get("delete_url")
    if delete_url:
        Website.objects.filter(url=delete_url).delete()

    return render(request, "website_monitor/monitor_website.html", {
        "form": form,
        "websites": Website.objects.order_by("-created_at"),
        "ping_results": PingResult.objects.order_by("-timestamp")[:10],
    })


# ---------------------------------------------------------------------------
# Port scanner
# ---------------------------------------------------------------------------

@customer_required
def scan_ports(request):
    if request.method != "POST":
        return render(request, "portscanner/scan.html")

    raw = request.POST.get("url", "")
    host = hostname_from(raw)
    error = target_error(host) if host else "Enter a valid domain name or IP address."
    if error:
        return render(request, "portscanner/scan.html", {"error_message": error})

    ip_address = socket.gethostbyname(host)
    open_ports, closed_ports, error_ports = [], [], []

    # The old loop scanned all 65,535 ports with a 1-second timeout, which
    # could take hours and time out the request. Common ports finish in seconds.
    for port in COMMON_PORTS:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(PORT_TIMEOUT)
            result = sock.connect_ex((ip_address, port))
        if result == 0:
            open_ports.append(port)
        elif result in (errno.ECONNREFUSED, 10061):  # 10061 is the Windows code
            closed_ports.append(port)
        else:
            error_ports.append(port)  # filtered or timed out

    return render(request, "portscanner/scan.html", {
        "url": host,
        "ip_address": ip_address,
        "open_ports": open_ports,
        "closed_ports": closed_ports,
        "error_ports": error_ports,
    })


# ---------------------------------------------------------------------------
# Link shortener
# ---------------------------------------------------------------------------

def generate_short_code(length=6):
    alphabet = string.ascii_letters + string.digits
    while True:
        code = "".join(secrets.choice(alphabet) for _ in range(length))
        if not ShortenedURL.objects.filter(short_code=code).exists():
            return code


def shorten_or_resolve_url(request, short_code=None):
    template = "bitlilink/shorten.html"

    if request.method == "POST":
        long_url = normalize_url(request.POST.get("long_url"))
        if not long_url:
            return render(request, template, {"error_message": "Enter a valid http:// or https:// link."})

        custom_code = request.POST.get("short_code", "").strip() or short_code
        if custom_code:
            if not SHORT_CODE_RE.match(custom_code):
                return render(request, template, {"error_message": "Custom codes must be 3 to 10 letters, numbers, - or _."})
            if ShortenedURL.objects.filter(short_code=custom_code).exists():
                return render(request, template, {"error_message": "That custom short code is already in use."})
            code = custom_code
        else:
            code = generate_short_code()

        shortened_url = ShortenedURL.objects.create(long_url=long_url, short_code=code)
        short_link = request.build_absolute_uri(reverse("resolve_url", args=[code]))
        return render(request, template, {"shortened_url": shortened_url, "short_link": short_link})

    if short_code:
        link = ShortenedURL.objects.filter(short_code=short_code).first()
        if link:
            return redirect(link.long_url)
        return render(request, template, {"error_message": "Short URL not found."})

    return render(request, template)


# ---------------------------------------------------------------------------
# XSS check (passive)
# ---------------------------------------------------------------------------

def analyze_xss_risk(url):
    """Look for signs that make XSS more likely or more damaging.

    This is a passive check of one page. It can't prove a site is safe.
    The old version flagged any page with a <script> tag, which is
    almost every website.
    """
    try:
        response = fetch(url)
    except requests.RequestException as exc:
        return False, f"Couldn't reach the site: {exc}"

    soup = BeautifulSoup(response.text, "html.parser")
    findings = []

    if "Content-Security-Policy" not in response.headers:
        findings.append("No Content-Security-Policy header, so the browser won't block injected scripts.")
    if response.headers.get("X-Content-Type-Options", "").lower() != "nosniff":
        findings.append("X-Content-Type-Options: nosniff is missing.")

    handlers = sum(
        1 for tag in soup.find_all(True) for attr in tag.attrs if attr.lower().startswith("on")
    )
    if handlers:
        findings.append(f"{handlers} inline event handler(s) such as onclick=, which prevent a strict CSP.")

    js_links = [
        tag for tag in soup.find_all(href=True)
        if str(tag["href"]).strip().lower().startswith("javascript:")
    ]
    if js_links:
        findings.append(f"{len(js_links)} javascript: link(s).")

    if findings:
        return True, "Potential XSS risk factors:\n- " + "\n- ".join(findings)
    return False, "No XSS risk factors found on this page. This check doesn't test inputs, so it can't prove the site is safe."


@customer_required
def xss_scanner(request):
    scanned_url = None
    form = ScanForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        url = form.cleaned_data["url"]
        error = target_error(url)
        if error:
            form.add_error("url", error)
        else:
            is_vulnerable, scan_result = analyze_xss_risk(url)
            scanned_url = ScannedURL.objects.create(url=url, is_vulnerable=is_vulnerable, scan_result=scan_result)

    return render(request, "crossSite/xss_scanner.html", {"form": form, "scanned_url": scanned_url})


# ---------------------------------------------------------------------------
# SQL injection checks
# ---------------------------------------------------------------------------

def shows_sql_error(text, baseline_text=""):
    """True if a database error appears that wasn't on the normal page."""
    text, baseline_text = text.lower(), baseline_text.lower()
    return any(sig in text and sig not in baseline_text for sig in SQL_ERROR_SIGNATURES)


def form_details(form):
    inputs = []
    for tag in form.find_all(["input", "textarea", "select"]):
        inputs.append({
            "type": (tag.get("type") or "text").lower(),
            "name": tag.get("name"),
            "value": tag.get("value", ""),
        })
    return {
        "action": form.get("action", ""),  # no .lower(): paths can be case-sensitive
        "method": (form.get("method") or "get").lower(),
        "inputs": inputs,
    }


def submit_form(session, method, target, data):
    try:
        if method == "post":
            return fetch(target, session=session, method="post", data=data)
        return fetch(target, session=session, params=data)
    except requests.RequestException:
        return None


@customer_required
def sql_injection_scan(request):
    """Tests the forms on a page (route: /scan/)."""
    if request.method != "POST":
        return render(request, "sqlInjection/sql_injection_scan.html")

    # Fixed: the old code only ran when the URL had no http://, returned
    # nothing otherwise, and quote() turned the URL into an invalid one.
    url, error = prepare_target(request.POST.get("url"))
    if error:
        messages.error(request, error)
        return render(request, "sqlInjection/sql_injection_scan.html")

    session = make_session()
    try:
        page = fetch(url, session=session)
    except requests.RequestException as exc:
        messages.error(request, f"Couldn't reach {url}: {exc}")
        return render(request, "sqlInjection/sql_injection_scan.html")

    found = []
    for form in BeautifulSoup(page.content, "html.parser").find_all("form")[:MAX_FORMS_PER_SCAN]:
        details = form_details(form)
        target = urljoin(url, details["action"])  # fixed: no longer compounds on each loop
        if target_error(target):
            continue  # form posts to a private address; skip it

        fields = [
            field for field in details["inputs"]
            if field["name"] and field["type"] not in ("submit", "button", "image", "file", "reset")
        ][:MAX_FIELDS_PER_FORM]
        if not fields:
            continue

        normal_data = {field["name"]: field["value"] or "test" for field in fields}
        baseline = submit_form(session, details["method"], target, normal_data)
        baseline_text = baseline.text if baseline is not None else ""

        vulnerable = False
        for field in fields:
            for payload in SQL_FORM_PAYLOADS:
                data = dict(normal_data, **{field["name"]: payload})
                response = submit_form(session, details["method"], target, data)
                if response is not None and shows_sql_error(response.text, baseline_text):
                    vulnerable = True
                    break
            if vulnerable:
                break

        if vulnerable:
            found.append((target, details["method"].upper()))

    for target, method in found:
        Vulnerability.objects.create(url=target, method=method)  # fixed: was always "POST"

    if not found:
        messages.info(request, f"No SQL errors were triggered on {url}.")

    return render(request, "sqlInjection/vulnerabilities.html", {
        "vulnerabilities": Vulnerability.objects.order_by("-detected_at"),
    })


@customer_required
def sql_injection_scanner(request):
    """Tests a URL's query string (route: /sqlInjection/)."""
    template = "sqlinjection2/sqlinjection_form.html"
    if request.method != "POST":
        return render(request, template)

    url, error = prepare_target(request.POST.get("url"))
    if error:
        messages.error(request, error)
        return render(request, template)

    is_vulnerable = False
    try:
        baseline_text = fetch(url).text
        for payload in SQL_URL_PAYLOADS:
            response = fetch(url + payload)
            # Fixed: the old check flagged any page containing the word
            # "error" or "syntax", which is most pages.
            if shows_sql_error(response.text, baseline_text):
                is_vulnerable = True
                break
    except requests.RequestException as exc:
        messages.error(request, f"Couldn't finish the scan: {exc}")
        return render(request, template)

    scan_result = SQLInjectionScanResult.objects.create(url=url, is_vulnerable=is_vulnerable)
    return render(request, template, {"scan_result": scan_result})


# ---------------------------------------------------------------------------
# CSRF check
# ---------------------------------------------------------------------------

def has_unprotected_post_form(response):
    """True if a POST form has no CSRF-token-like field.

    Fixed: the old version returned True (vulnerable) when it FOUND a token,
    so protected sites were reported as vulnerable and the other way round.
    """
    soup = BeautifulSoup(response.text, "html.parser")
    for form in soup.find_all("form"):
        if (form.get("method") or "get").lower() != "post":
            continue
        names = [(tag.get("name") or "").lower() for tag in form.find_all("input")]
        if not any(hint in name for name in names for hint in CSRF_TOKEN_HINTS):
            return True
    return False


@customer_required
def csrf_scanner(request):
    form = CSFScannerForm(request.POST or None)

    if request.method == "POST" and form.is_valid():
        url = form.cleaned_data["url"]
        error = target_error(url)
        if error:
            form.add_error("url", error)
        else:
            try:
                is_vulnerable = has_unprotected_post_form(fetch(url))
                CSFScannerResult.objects.create(url=url, is_vulnerable=is_vulnerable)
                return render(request, "csrf/csrf_form.html", {"url": url, "is_vulnerable": is_vulnerable})
            except requests.RequestException as exc:
                form.add_error("url", f"Couldn't reach the site: {exc}")

    return render(request, "csrf/csrf_form.html", {"form": form})


# ---------------------------------------------------------------------------
# Admin pages (all need an admin login now)
# ---------------------------------------------------------------------------

@admin_required
def scanned_website_list(request):
    return render(request, "AdminPage/scanned_website_list.html", {"websites": ScannedWebsite.objects.all()})


@admin_required
def website_list(request):
    return render(request, "AdminPage/monitor_list.html", {"websites": Website.objects.all()})


@admin_required
def Abitlilink(request):
    return render(request, "AdminPage/AdminBitlilink.html", {"websites": ShortenedURL.objects.all()})


@admin_required
def xss_List(request):
    return render(request, "AdminPage/CrossSiteList.html", {"xss": ScannedURL.objects.all()})


@admin_required
def customer_list(request):
    return render(request, "AdminPage/Customer_list.html", {"customer": Customer.objects.all()})


@admin_required
def csrf_list(request):
    return render(request, "AdminPage/csrfList.html", {"csrf": CSFScannerResult.objects.all()})


@admin_required
def sqlList(request):
    return render(request, "AdminPage/sqlInjection.html", {"sqlInject": SQLInjectionScanResult.objects.all()})


# Deletes only accept POST (your templates already use POST forms), so a
# link or image on another site can't delete records.

@require_POST
@admin_required
def delete_xss_scan(request, scan_id):
    ScannedURL.objects.filter(pk=scan_id).delete()
    return redirect("xss_List")


@require_POST
@admin_required
def customer_Delete(request, cust_id):
    Customer.objects.filter(customer_id=cust_id).delete()
    return redirect("customer_list")


@require_POST
@admin_required
def del_bit(request, b_id):
    ShortenedURL.objects.filter(pk=b_id).delete()
    return redirect("Abitlilink")


@require_POST
@admin_required
def del_website(request, w_id):
    Website.objects.filter(pk=w_id).delete()
    return redirect("website_list")


@require_POST
@admin_required
def csrfDel(request, cr_id):
    CSFScannerResult.objects.filter(pk=cr_id).delete()
    return redirect("csrf_list")


@require_POST
@admin_required
def sql_del(request, sql_id):
    SQLInjectionScanResult.objects.filter(pk=sql_id).delete()
    return redirect("sqlList")
