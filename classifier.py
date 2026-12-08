import re

def classify_ioc(ioc):
    ioc = ioc.strip()

    ipv4_pattern   = r"^(\d{1,3}\.){3}\d{1,3}$"
    ipv6_pattern   = r"^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$"
    md5_pattern    = r"^[a-fA-F0-9]{32}$"
    sha1_pattern   = r"^[a-fA-F0-9]{40}$"
    sha256_pattern = r"^[a-fA-F0-9]{64}$"
    domain_pattern = r"^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$"

    if re.match(ipv4_pattern, ioc):
        return "ipv4"
    if re.match(ipv6_pattern, ioc):
        return "ipv6"
    if re.match(md5_pattern, ioc):
        return "md5"
    if re.match(sha1_pattern, ioc):
        return "sha1"
    if re.match(sha256_pattern, ioc):
        return "sha256"
    if re.match(domain_pattern, ioc):
        return "domain"

    return "unknown"


if __name__ == "__main__":
    test_cases = [
        "8.8.8.8",
        "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        "example.com",
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "not_an_ioc???",
    ]

    for ioc in test_cases:
        print(f"{ioc[:40]:<42} → {classify_ioc(ioc)}")