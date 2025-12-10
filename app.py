import base64
import io
import os
from datetime import datetime
import qrcode
import requests
from flask import Flask, render_template, request

# Create the Flask application instance. This object will be used to
# register routes and configure the application. Using a single app
# instance makes it easy to manage configuration and integrate with
# extensions if needed in future exercises.
app = Flask(__name__)


@app.route('/')
def index():
    """Render the home page.

    The index route serves the main landing page of the application,
    which lists available tools and links to their respective pages.
    """
    return render_template('index.html')


@app.route('/qr-generator', methods=['GET', 'POST'])
def qr_generator():
    """Generate and display a QR code based on user input.

    Accepts GET and POST requests. On POST, it creates a QR code using
    the qrcode library based on the provided content and size. The QR
    image is converted to a base64 string so it can be embedded
    directly in the HTML template without needing to save a file on
    disk.
    """
    qr_code = None

    # Process form submission only on POST requests.
    if request.method == 'POST':
        # Retrieve form data. `content` holds the text/URL to encode
        # and `size` defines the scaling factor for the QR code boxes.
        content = request.form.get('content')
        size = int(request.form.get('size', 10))

        # Configure and generate the QR code. We set a fixed version
        # number and error correction level for simplicity. Box size
        # controls the pixel size of each square in the QR code.
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=size,
            border=4,
        )
        qr.add_data(content)
        qr.make(fit=True)

        # Create the image and set foreground/background colors.
        img = qr.make_image(fill_color="black", back_color="white")

        # Convert the image to a bytes buffer and then to a base64
        # string. This encoded string can be embedded directly in
        # the img src attribute in the template.
        buffered = io.BytesIO()
        img.save(buffered, format="PNG")
        qr_code = base64.b64encode(buffered.getvalue()).decode('utf-8')

    return render_template('qr_generator.html', qr_code=qr_code)


@app.route('/ip-lookup', methods=['GET', 'POST'])
def ip_lookup():
    """Check if an IP address has been reported for abuse.

    Accepts a POST request containing an IP address, queries the
    AbuseIPDB API, and formats the results for display. A GET request
    simply renders the form with no result.
    """
    result = None
    error = None

    # Load environment variables from a .env file if present. This
    # manual loader replicates the behavior of python-dotenv without
    # requiring the dependency.
    def _load_env():
        env_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '.env'))
        if os.path.exists(env_path):
            with open(env_path) as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#') or '=' not in line:
                        continue
                    key, _, value = line.partition('=')
                    os.environ.setdefault(key.strip(), value.strip())
    _load_env()

    if request.method == 'POST':
        ip_address = request.form.get('ip_address')
        # Retrieve API key from environment
        api_key = os.getenv('ABUSEIPDB_API_KEY', '').strip()
        # If the API key is not set or is a placeholder, skip the API call
        if not api_key or api_key.lower() == 'your_api_key_here':
            error = 'AbuseIPDB API key is not configured.'
        else:
            headers = {
                'Accept': 'application/json',
                'Key': api_key
            }
            params = {
                'ipAddress': ip_address,
                'maxAgeInDays': 90,
                'verbose': True
            }
            try:
                response = requests.get(
                    'https://api.abuseipdb.com/api/v2/check',
                    headers=headers,
                    params=params,
                    timeout=10
                )
                if response.status_code == 200:
                    data = response.json().get('data', {})
                    last_reported = None
                    if data.get('lastReportedAt'):
                        try:
                            dt = datetime.fromisoformat(data['lastReportedAt'].replace('Z', '+00:00'))
                            last_reported = dt.strftime('%Y-%m-%d %H:%M:%S')
                        except Exception:
                            last_reported = data['lastReportedAt']
                    result = {
                        'ip': data.get('ipAddress', ip_address),
                        'is_malicious': data.get('abuseConfidenceScore', 0) > 20,
                        'abuse_score': data.get('abuseConfidenceScore', 0),
                        'isp': data.get('isp', 'Unknown'),
                        'domain': data.get('domain', 'Unknown'),
                        'country_code': data.get('countryCode', 'Unknown'),
                        'country_name': data.get('countryName', 'Unknown'),
                        'usage_type': data.get('usageType', 'Unknown'),
                        'reports': data.get('totalReports', 0),
                        'last_reported': last_reported
                    }
                else:
                    error = f"API Error: {response.status_code} - {response.text}"
            except Exception as exc:
                error = f"An error occurred: {exc}"
    return render_template('ip_lookup.html', result=result, error=error)


@app.route('/email-lookup', methods=['GET', 'POST'])
def email_lookup():
    """Simulate an email breach lookup tool.

    Accepts GET and POST requests. On POST, checks the provided email
    against a simulated breach database. If the email appears in any
    breaches, information about those incidents is returned. Otherwise
    a clean result is shown. In a real application, this would query
    a service like Have I Been Pwned.
    """
    result = None
    error = None

    # A simple simulated breach database. Each entry contains a
    # breach name and additional details. Emails listed here will be
    # reported as compromised. Replace or extend this dictionary with
    # actual data or integrate with an API as needed.
    breach_db = {
        'example@domain.com': [
            {
                'name': 'Example Breach',
                'date': '2021-05-15',
                'description': 'User data including email addresses and hashed passwords were exposed.'
            },
            {
                'name': 'Another Breach',
                'date': '2020-12-01',
                'description': 'A large-scale data leak that included email addresses and usernames.'
            }
        ],
        'test@utica.edu': [
            {
                'name': 'University Leak',
                'date': '2022-08-30',
                'description': 'An unauthorized access event exposed email addresses associated with student accounts.'
            }
        ]
    }

    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        if not email:
            error = 'Please enter a valid email address.'
        else:
            # Check if email exists in the simulated database
            breaches = breach_db.get(email)
            result = {
                'email': email,
                'breaches': breaches or []
            }
    return render_template('email_lookup.html', result=result, error=error)


@app.route('/about')
def about():
    """Render the personalized About Me page.

    This route serves the about page, which provides information about
    the developer, the project, and relevant skills and background.
    """
    return render_template('about.html')


if __name__ == '__main__':
    # Enable debug mode so changes reload automatically during
    # development. In a production environment, debug should be
    # disabled and a proper WSGI server used instead of the Flask
    # development server.
    app.run(debug=True)