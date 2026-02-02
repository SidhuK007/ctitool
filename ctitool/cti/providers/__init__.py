from __future__ import annotations

from cti.providers.rdap import RDAPProvider
from cti.providers.ipinfo import IPinfoProvider
from cti.providers.ipapi import IPAPIProvider
from cti.providers.shodan import ShodanProvider
from cti.providers.censys import CensysProvider
from cti.providers.virustotal import VirusTotalProvider
from cti.providers.hybrid_analysis import HybridAnalysisProvider
from cti.providers.crtsh import CrtShProvider

def get_providers():
    # cheap -> expensive order
    return [
        RDAPProvider(),
        IPinfoProvider(),
        IPAPIProvider(),
        ShodanProvider(),
        CensysProvider(),
        VirusTotalProvider(),
        HybridAnalysisProvider(),
        CrtShProvider(),
    ]
