# WebSiteSecurity

# WebSiteSecurity

A Django web app for monitoring websites and running basic security checks on them. Users log in to check whether a site is up, measure response times, and test for common weaknesses such as SQL injection, missing CSRF protection, and cross-site scripting (XSS) risks. Admins can review and clean up every scan result from a separate dashboard.

> **Only scan websites you own or have written permission to test.** Running injection tests or port scans against someone else's site can be illegal, even for learning or for a project.

## Features

**For users**

- **Website monitor**: save a site and record its HTTP status code and response time.
- **Ping tools**: check whether a site is online, find its IP address, and measure average ping time.
- **Port scanner**: check 22 common ports (SSH, HTTP, HTTPS, MySQL, RDP and others) and report which are open, closed or filtered.
- **SQL injection scanner**: two modes. One tests a URL's query string, and the other finds the forms on a page and tests each field. Both look for real database error messages that the normal page doesn't show.
- **CSRF scanner**: flags POST forms that don't include an anti-CSRF token.
- **XSS risk check**: a passive check that looks for a missing Content-Security-Policy header, a missing `X-Content-Type-Options` header, inline event handlers such as `onclick=`, and `javascript:` links.
- **Link shortener**: turn a long URL into a short `/s/<code>/` link, with an optional custom code.
- **Contact form**: messages are saved to the database and emailed to the site owner.

**For admins**

- View and delete monitored websites, short links, customers, and XSS, CSRF and SQL injection results.

## Tech stack

- Python 3.10–3.12
- Django 4.2
- MySQL (through PyMySQL), or SQLite for local development
- requests and Beautiful Soup 4 for fetching and parsing pages
- HTML, CSS and Bootstrap 4 for the front end

## Project structure

```
WebSiteSecurity/
└── backup/                     Django project root (run commands from here)
    ├── manage.py
    ├── requirements.txt
    ├── backup/                 Project settings
    │   ├── settings.py
    │   └── urls.py
    └── monitorWeb/             Main app
        ├── views.py            Pages, scanners and login logic
        ├── models.py           Database tables
        ├── forms.py
        ├── urls.py             All routes
        ├── static/             CSS, JavaScript and background images
        └── templates/          HTML pages
            ├── HomePage/       Public pages, login, registration
            ├── AdminPage/      Admin dashboard
            └── ...             One folder per scanner
```

## Getting started

### 1. Clone the repository and create a virtual environment

```bash
git clone https://github.com/yashjt/WebSiteSecurity.git
cd WebSiteSecurity/backup
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Set up the database

The project is set up for **MySQL** by default. Pick one of these options.

**MySQL with MAMP (macOS).** Start MAMP, open phpMyAdmin, and create a database named `sp2`. The default settings connect through MAMP's socket with the user `root` and password `root`.

**MySQL with Homebrew.**

```bash
brew install mysql
brew services start mysql
mysql -u root -e "CREATE DATABASE sp2;"
```

Then change `DATABASES` in `backup/settings.py` to:

```python
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.mysql',
        'NAME': 'sp2',
        'USER': 'root',
        'PASSWORD': '',
        'HOST': '127.0.0.1',
        'PORT': '3306',
    }
}
```

**SQLite (quickest, nothing to install).** Replace the whole `DATABASES` block with:

```python
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}
```

### 3. Create the tables

```bash
python manage.py makemigrations
python manage.py migrate
```

### 4. Create an admin account

Admin accounts can't be made through the website, so create one from the Django shell:

```bash
python manage.py shell
```

```python
from django.contrib.auth.hashers import make_password
from monitorWeb.models import Admin1
Admin1.objects.create(admin_name="admin", password=make_password("choose-a-strong-password"))
exit()
```

### 5. Run the server

```bash
python manage.py runserver
```

Open <http://127.0.0.1:8000/>. Register a user account at `/register/`, or log in as an admin at `/Adminlogin/`.

## Configuration

Add or change these in `backup/settings.py`.

| Setting | What it does | Suggested value |
|---|---|---|
| `SESSION_COOKIE_SECURE` | Sends the login cookie only over HTTPS. If this is `True` while you run on plain `http://`, logins won't stick. | `not DEBUG` |
| `SCANNER_ALLOW_PRIVATE_TARGETS` | Lets the scanners target `localhost` and private network addresses. Off by default so the server can't be used to probe its own network. | `True` only to test your own local sites |
| `CONTACT_FROM_EMAIL` | Sender address for contact form emails. | Your email |
| `CONTACT_RECIPIENTS` | List of addresses that receive contact form messages. | `["you@example.com"]` |
| `EMAIL_BACKEND` | How Django sends email. The console backend prints emails in the terminal instead of sending them. | `"django.core.mail.backends.console.EmailBackend"` for development |

To send real email, set `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD` and `EMAIL_USE_TLS` for your mail provider. For Gmail you need an app password.

## Pages and routes

| URL | Page | Login needed |
|---|---|---|
| `/` or `/index/` | Home page | No |
| `/about/`, `/info/`, `/contact/` | About, information and contact pages | No |
| `/register/`, `/login/`, `/logout_view/` | User accounts | No |
| `/monitor/` | Website monitor (main dashboard) | User |
| `/ping/`, `/pingCommand/`, `/pingScanner/` | Ping tools | User |
| `/port/` | Port scanner | User |
| `/sqlInjection/` | SQL injection scan of a URL | User |
| `/scan/` | SQL injection scan of a page's forms | User |
| `/csrf-scan/` | CSRF scanner | User |
| `/xss/` | XSS risk check | User |
| `/bitlilink/` | Link shortener | No |
| `/s/<code>/` | Follow a short link | No |
| `/Adminlogin/` | Admin login | No |
| `/websiteList/`, `/customerList/`, `/xssList/`, `/csrfList/`, `/sqlList/`, `/abitlilink/` | Admin dashboard pages | Admin |

## Security notes

- Passwords are hashed with Django's PBKDF2 hasher. Accounts created before hashing was added are upgraded automatically the next time they log in.
- Scanner and admin pages need a login, and admin deletes only accept POST requests.
- Every outgoing request has a 10-second timeout.
- The scanners send an honest `WebSiteSecurity-Scanner/1.0` User-Agent, so site owners can see where the traffic comes from.
- The SQL injection tests use read-only payloads. Destructive payloads such as `DROP TABLE` aren't included.

**Before you deploy anywhere public:**

- Set `DEBUG = False` and fill in `ALLOWED_HOSTS`.
- Move `SECRET_KEY` and the database password out of `settings.py` and into environment variables.
- Serve the site over HTTPS.

## Limitations

These checks are for learning. They are not a replacement for a professional security audit or a dedicated tool such as OWASP ZAP or Burp Suite.

- The XSS check only reads the page. It doesn't test inputs, so a clean result doesn't prove a site is safe.
- The SQL injection scanners only detect errors that the site displays. A site that hides its errors can still be vulnerable.
- The CSRF scanner only looks for token fields in forms. It doesn't check SameSite cookies or header-based protection.
- The port scanner checks common ports only, not all 65,535.
- Many servers block ping, so a failed ping doesn't always mean a site is down.

## Troubleshooting

**`Can't connect to MySQL server ... No such file or directory`**
MySQL isn't running, or the socket path in `settings.py` is wrong. Start MAMP, or use one of the other database options in step 2.

**You log in, but you land back on the login page**
`SESSION_COOKIE_SECURE` is `True` while you're using `http://`. Set it to `not DEBUG`, restart the server, and clear your cookies for `127.0.0.1`.

**Strange errors on Python 3.13 or newer**
Django 4.2 officially supports Python up to 3.12. Recreate the virtual environment with `python3.12 -m venv venv`, or upgrade to Django 5.2.

**`STATICFILES_DIRS ... does not exist` warning**
This is harmless. Create an empty `static` folder next to `manage.py`, or remove the `STATICFILES_DIRS` line from `settings.py`.

**The ping scanner fails on Windows**
Make sure `ping` is available in your terminal. The app picks the right options for Windows, macOS and Linux automatically.

## Author

Yash Patel ([@yashjt](https://github.com/yashjt))