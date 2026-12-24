"""What may be looked up outside ``allowed_hosts`` (C1.6, C1.7): names and addresses only, no network code."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

CT_LOG_HOST = "crt.sh"

# Domains under which strangers have their own sites. Looking up "all subdomains" there would list other people's.
SHARED_SUFFIXES = (
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "herokuapp.com",
    "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "windows.net", "azureedge.net", "azurefd.net",
    "trafficmanager.net", "amazonaws.com", "cloudfront.net", "elasticbeanstalk.com", "googleapis.com", "appspot.com",
    "web.app", "firebaseapp.com", "myshopify.com", "wordpress.com", "blogspot.com", "wixsite.com", "webflow.io",
    "onrender.com", "fly.dev", "ngrok.io", "surge.sh",
)  # fmt: skip
_COUNTRY_SECOND = {"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go", "gob", "nom", "ltd", "plc"}


def under(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def shared_domain(domain: str) -> bool:
    """True for co.uk-style suffixes, single labels and hosting domains shared by many customers."""
    labels = domain.split(".")
    if len(labels) < 2 or labels[-1].isdigit() or domain in SHARED_SUFFIXES:
        return True
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _COUNTRY_SECOND


_NAME = r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]"
_S3_ENDPOINT = r"s3(?:[.-](?!website)(?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com"
_S3_HOST = re.compile(rf"^({_NAME})\.({_S3_ENDPOINT})$")
_S3_PATH = re.compile(rf"^{_S3_ENDPOINT}$")
_GCS_HOST = re.compile(rf"^({_NAME})\.storage\.googleapis\.com$")
_AZURE_HOST = re.compile(r"^([a-z0-9]{3,24})\.blob\.core\.windows\.net$")
_BUCKET_NAME = re.compile(rf"^{_NAME}$")

# Storage links in a page or script: scheme (or //), a storage host, and the start of the path.
BUCKET_LINK = re.compile(
    r"(?:https?:)?//((?:[a-z0-9][a-z0-9._-]*\.)?(?:s3[a-z0-9.-]*\.amazonaws\.com|storage\.googleapis\.com"
    r"|blob\.core\.windows\.net)(?:/[A-Za-z0-9._$-]*)?)", re.I)  # fmt: skip


@dataclass(frozen=True)
class Bucket:
    provider: str  # "Amazon S3", "Google Cloud Storage", "Azure Blob"
    name: str  # the bucket, or account/container on Azure
    list_url: str  # asks for a listing of at most one entry


def parse_bucket(url: str) -> Bucket | None:
    """The bucket a storage URL belongs to, or None if it isn't one we know."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    first = parts.path.lstrip("/").split("/", 1)[0]
    if m := _S3_HOST.match(host):
        return Bucket("Amazon S3", m[1], f"https://{host}/?list-type=2&max-keys=1")
    if _S3_PATH.match(host) and _BUCKET_NAME.match(first):
        return Bucket("Amazon S3", first, f"https://{host}/{first}?list-type=2&max-keys=1")
    name = m[1] if (m := _GCS_HOST.match(host)) else first if host == "storage.googleapis.com" else ""
    if _BUCKET_NAME.match(name):
        return Bucket("Google Cloud Storage", name, f"https://storage.googleapis.com/{name}?max-keys=1")
    if (m := _AZURE_HOST.match(host)) and re.fullmatch(r"\$web|\$root|[a-z0-9-]{3,63}", first):
        return Bucket("Azure Blob", f"{m[1]}/{first}",
                      f"https://{host}/{first}?restype=container&comp=list&maxresults=1")  # fmt: skip
    return None


def ct_log_url(domain: str) -> str:
    return f"https://{CT_LOG_HOST}/?q=%25.{domain}&output=json"
