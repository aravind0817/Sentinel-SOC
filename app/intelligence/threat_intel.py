import ipaddress


# Simulated Threat Intelligence Feed
# Documentation IP addresses are used for safe testing.

IOC_DATABASE = {
    "198.51.100.10": {
        "threat_type": "Command and Control",
        "confidence": 95,
        "severity": "Critical",
        "source": "Simulated IOC Feed",
        "description": "Simulated command-and-control indicator."
    },

    "203.0.113.25": {
        "threat_type": "Malicious Scanning",
        "confidence": 90,
        "severity": "High",
        "source": "Simulated IOC Feed",
        "description": "Simulated suspicious scanning indicator."
    },

    "192.0.2.50": {
        "threat_type": "Suspicious Outbound Traffic",
        "confidence": 85,
        "severity": "High",
        "source": "Simulated IOC Feed",
        "description": "Simulated suspicious outbound traffic indicator."
    }
}

# --------------------------------------------------
# GET ALL SIMULATED THREAT INDICATORS
# --------------------------------------------------

def get_all_threat_indicators():

    indicators = []

    for ip_address, intelligence in IOC_DATABASE.items():

        indicator = {
            "ip_address": ip_address,
            "status": "Threat Detected",
            "is_malicious": True,
            **intelligence
        }

        indicators.append(indicator)

    return indicators

def lookup_ip_reputation(ip_address):

    try:
        ipaddress.ip_address(ip_address)

    except ValueError:
        return {
            "ip_address": ip_address,
            "status": "Invalid IP",
            "is_malicious": False,
            "confidence": 0,
            "threat_type": "Unknown"
        }

    # Check the simulated IOC database
    if ip_address in IOC_DATABASE:

        intelligence = IOC_DATABASE[ip_address]

        return {
            "ip_address": ip_address,
            "status": "Threat Detected",
            "is_malicious": True,
            **intelligence
        }

    # Identify internal/private addresses
    ip = ipaddress.ip_address(ip_address)

    if ip.is_private or ip.is_loopback:
        return {
            "ip_address": ip_address,
            "status": "Internal Address",
            "is_malicious": False,
            "confidence": 0,
            "threat_type": "Internal Network",
            "source": "IP Classification"
        }

    # Address not found in the feed
    return {
        "ip_address": ip_address,
        "status": "Unknown",
        "is_malicious": False,
        "confidence": 0,
        "threat_type": "No Known Threat",
        "source": "Simulated IOC Feed"
    }


if __name__ == "__main__":

    test_ips = [
        "198.51.100.10",
        "203.0.113.25",
        "192.168.1.45",
        "8.8.8.8"
    ]

    print("\nSENTINEL SOC - THREAT INTELLIGENCE")
    print("=" * 50)

    for ip in test_ips:

        result = lookup_ip_reputation(ip)

        print("\nIP Address:", result["ip_address"])
        print("Status:", result["status"])
        print("Threat Type:", result["threat_type"])
        print("Confidence:", result["confidence"])
        print("Malicious:", result["is_malicious"])

    print("\nThreat intelligence test completed.")