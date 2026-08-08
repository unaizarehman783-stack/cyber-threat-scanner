"""
CYBER THREAT SCANNER DASHBOARD
--------------------------------
This app uses the VirusTotal API to scan URLs, IP addresses, and files
for malware/phishing threats. The GUI is built with Streamlit
(Python's easiest web-GUI framework).

Concepts covered in this file:
1. Streamlit GUI components (buttons, tabs, text input, file uploader)
2. Making REST API calls with the requests library
3. base64 encoding (used to build VirusTotal's URL ID)
4. File hashing with hashlib (SHA-256)
5. Parsing JSON responses
6. Error handling (invalid API key, no internet, rate limits)
"""

import streamlit as st
import requests
import hashlib
import base64
import time

# ---------------------------------------------------------
# STEP 1: PAGE CONFIG
# Tells Streamlit the page title, icon, and layout style
# ---------------------------------------------------------
st.set_page_config(
    page_title="Cyber Threat Scanner",
    page_icon="🛡️",
    layout="centered"
)

# ---------------------------------------------------------
# STEP 2: API KEY SETUP
# We take the API key from the user via the sidebar (never hardcode it),
# so this project can be safely pushed to GitHub without leaking your key.
# ---------------------------------------------------------
st.sidebar.title("⚙️ Settings")
api_key = st.sidebar.text_input("VirusTotal API Key", type="password")
st.sidebar.markdown(
    "[Get a free API key here](https://www.virustotal.com/gui/join-us)"
)
st.sidebar.info("Tip: Never hardcode your API key directly into code you push to GitHub!")

BASE_URL = "https://www.virustotal.com/api/v3"


# ---------------------------------------------------------
# STEP 3: HELPER FUNCTIONS
# Keeping API logic separate from GUI code is good practice —
# this is called "separation of concerns".
# ---------------------------------------------------------

def get_headers():
    """Headers required for every API request (this is where the API key goes)."""
    return {"x-apikey": api_key}


def scan_url(target_url: str):
    """
    Scanning a URL with VirusTotal takes 2 steps:
    1. Submit the URL for scanning
    2. Build the URL's unique "ID" (base64 encoded) and fetch the report
    """
    # Step A: Submit the URL (VirusTotal queues it for scanning)
    response = requests.post(
        f"{BASE_URL}/urls",
        headers=get_headers(),
        data={"url": target_url}
    )

    if response.status_code != 200:
        return None, f"Error: {response.status_code} - {response.text}"

    # Step B: Build the URL's unique ID
    # VirusTotal's rule: base64 (URL-safe) encode the URL, then strip '=' padding
    url_id = base64.urlsafe_b64encode(target_url.encode()).decode().strip("=")

    # Step C: Wait a moment so the scan has time to complete
    time.sleep(2)

    # Step D: Fetch the report
    report = requests.get(f"{BASE_URL}/urls/{url_id}", headers=get_headers())

    if report.status_code != 200:
        return None, f"Report fetch error: {report.status_code}"

    return report.json(), None


def scan_ip(ip_address: str):
    """Checks the reputation of an IP address."""
    response = requests.get(f"{BASE_URL}/ip_addresses/{ip_address}", headers=get_headers())

    if response.status_code != 200:
        return None, f"Error: {response.status_code} - {response.text}"

    return response.json(), None


def scan_file(file_bytes: bytes, file_name: str):
    """
    We don't upload the raw file directly (slow, and a privacy concern).
    Instead we compute its SHA-256 hash first — if that hash already
    exists in VirusTotal's database (meaning someone else scanned it
    before), we get the result instantly.
    """
    file_hash = hashlib.sha256(file_bytes).hexdigest()

    response = requests.get(f"{BASE_URL}/files/{file_hash}", headers=get_headers())

    if response.status_code == 404:
        return None, "not_found"  # Hash not found in the database
    elif response.status_code != 200:
        return None, f"Error: {response.status_code} - {response.text}"

    return response.json(), None


def show_verdict(stats: dict):
    """
    VirusTotal's response includes a 'stats' dictionary like:
    {"malicious": 2, "suspicious": 0, "harmless": 65, "undetected": 5}
    This function displays it as a colorful GUI summary.
    """
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    undetected = stats.get("undetected", 0)
    total = malicious + suspicious + harmless + undetected

    # Decide the overall verdict
    if malicious > 0:
        st.error(f"🚨 WARNING! {malicious} security engines flagged this as MALICIOUS.")
    elif suspicious > 0:
        st.warning(f"⚠️ Possible risk — {suspicious} engines flagged this as SUSPICIOUS.")
    else:
        st.success("✅ Looks safe — no engine flagged this as malicious.")

    # Show the numbers in 4 columns
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("🔴 Malicious", malicious)
    col2.metric("🟡 Suspicious", suspicious)
    col3.metric("🟢 Harmless", harmless)
    col4.metric("⚪ Undetected", undetected)

    st.caption(f"Total engines that scanned this: {total}")


# ---------------------------------------------------------
# STEP 4: MAIN GUI - TITLE AND TABS
# Streamlit tabs let us fit 3 separate scanners on one page
# ---------------------------------------------------------
st.title("🛡️ Cyber Threat Scanner Dashboard")
st.write("Scan URLs, IP addresses, or files using VirusTotal — a combined result from 70+ antivirus engines.")

tab1, tab2, tab3 = st.tabs(["🔗 URL Scanner", "🌐 IP Scanner", "📁 File Scanner"])

# ----------------- TAB 1: URL SCANNER -----------------
with tab1:
    st.subheader("Scan a URL")
    url_input = st.text_input("Enter a website URL", placeholder="https://example.com")

    if st.button("Scan URL", key="url_btn"):
        if not api_key:
            st.warning("Please enter your API key in the sidebar first!")
        elif not url_input:
            st.warning("Please enter a URL first!")
        else:
            with st.spinner("Scanning... please wait"):
                result, error = scan_url(url_input)

            if error:
                st.error(error)
            else:
                stats = result["data"]["attributes"]["last_analysis_stats"]
                show_verdict(stats)

# ----------------- TAB 2: IP SCANNER -----------------
with tab2:
    st.subheader("Scan an IP Address")
    ip_input = st.text_input("Enter an IP address", placeholder="8.8.8.8")

    if st.button("Scan IP", key="ip_btn"):
        if not api_key:
            st.warning("Please enter your API key in the sidebar first!")
        elif not ip_input:
            st.warning("Please enter an IP address first!")
        else:
            with st.spinner("Scanning..."):
                result, error = scan_ip(ip_input)

            if error:
                st.error(error)
            else:
                attributes = result["data"]["attributes"]
                stats = attributes["last_analysis_stats"]
                show_verdict(stats)

                # Bonus info: show country and ISP
                st.write(f"**Country:** {attributes.get('country', 'N/A')}")
                st.write(f"**ISP/Owner:** {attributes.get('as_owner', 'N/A')}")

# ----------------- TAB 3: FILE SCANNER -----------------
with tab3:
    st.subheader("Scan a File")
    uploaded_file = st.file_uploader("Upload a file")

    if st.button("Scan File", key="file_btn"):
        if not api_key:
            st.warning("Please enter your API key in the sidebar first!")
        elif not uploaded_file:
            st.warning("Please upload a file first!")
        else:
            with st.spinner("Computing hash and checking..."):
                file_bytes = uploaded_file.read()
                result, error = scan_file(file_bytes, uploaded_file.name)

            if error == "not_found":
                st.info(
                    "This file hasn't been scanned before, so it's not in the database yet. "
                    "(Uploading a brand-new file for scanning requires a different API endpoint on the free tier.)"
                )
            elif error:
                st.error(error)
            else:
                stats = result["data"]["attributes"]["last_analysis_stats"]
                show_verdict(stats)
                st.write(f"**File name:** {uploaded_file.name}")
                sha256 = result["data"]["attributes"].get("sha256", "N/A")
                st.code(sha256, language=None)

st.divider()
st.caption("Built with Python + Streamlit + VirusTotal API — a learning project for a cybersecurity portfolio.")
