"""Official Python client for the DomainTrips API.

WHOIS, DNS, SSL, email, security and SEO checks for any domain, URL or IP.
Create an API key at https://domaintrips.com/api-keys.
"""

from .client import DEFAULT_BASE_URL, DomainTrips, DomainTripsError, Result

__all__ = ["DEFAULT_BASE_URL", "DomainTrips", "DomainTripsError", "Result"]
__version__ = "0.1.0"
