"""Curated offline advisory records used as deterministic fallback and test baseline."""

CURATED_ADVISORIES: list[dict] = [
    {
        "source": "curated_local",
        "advisory_id": "GHSA-wf5p-g6vw-rhxx",
        "aliases": ["CVE-2024-39338"],
        "summary": "axios Server-Side Request Forgery via unexpected behavior in URL parsing",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe_ids": ["CWE-918"],
        "affected_ranges": [
            {
                "ecosystem": "npm",
                "package_name": "axios",
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "1.3.2"}, {"fixed": "1.7.4"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/GHSA-wf5p-g6vw-rhxx"],
    },
    {
        "source": "curated_local",
        "advisory_id": "GHSA-35jh-r3h4-6jhm",
        "aliases": ["CVE-2021-23337"],
        "summary": "lodash Command Injection via template function",
        "severity": "HIGH",
        "cvss_score": 7.2,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        "cwe_ids": ["CWE-94"],
        "affected_ranges": [
            {
                "ecosystem": "npm",
                "package_name": "lodash",
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "4.17.21"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm"],
    },
    {
        "source": "curated_local",
        "advisory_id": "GHSA-jchw-25xp-jwwc",
        "aliases": ["CVE-2023-26159"],
        "summary": "follow-redirects Improper Input Validation on URL authority handling",
        "severity": "MEDIUM",
        "cvss_score": 6.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cwe_ids": ["CWE-20"],
        "affected_ranges": [
            {
                "ecosystem": "npm",
                "package_name": "follow-redirects",
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "1.15.4"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/GHSA-jchw-25xp-jwwc"],
    },
    {
        "source": "curated_local",
        "advisory_id": "PYSEC-2023-62",
        "aliases": ["CVE-2023-30861"],
        "summary": "Flask possible disclosure of permanent session cookie due to missing Vary: Cookie header",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe_ids": ["CWE-539"],
        "affected_ranges": [
            {
                "ecosystem": "pip",
                "package_name": "flask",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "2.3.2"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/PYSEC-2023-62"],
    },
    {
        "source": "curated_local",
        "advisory_id": "GHSA-xg9f-g7g7-2323",
        "aliases": ["CVE-2023-25577"],
        "summary": "Werkzeug high resource usage when parsing multipart/form-data requests",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "cwe_ids": ["CWE-400"],
        "affected_ranges": [
            {
                "ecosystem": "pip",
                "package_name": "werkzeug",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "2.2.3"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/GHSA-xg9f-g7g7-2323"],
    },
    {
        "source": "curated_local",
        "advisory_id": "GHSA-j8r2-6x86-q33q",
        "aliases": ["CVE-2023-32681"],
        "summary": "Requests unintended leak of Proxy-Authorization header to destination servers",
        "severity": "MEDIUM",
        "cvss_score": 6.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N",
        "cwe_ids": ["CWE-200"],
        "affected_ranges": [
            {
                "ecosystem": "pip",
                "package_name": "requests",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q"],
    },
    {
        "source": "curated_local",
        "advisory_id": "GHSA-v845-jxx5-vc9f",
        "aliases": ["CVE-2023-43804"],
        "summary": "urllib3 Cookie request header not stripped during cross-origin redirects",
        "severity": "HIGH",
        "cvss_score": 8.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "cwe_ids": ["CWE-200"],
        "affected_ranges": [
            {
                "ecosystem": "pip",
                "package_name": "urllib3",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "1.26.17"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/GHSA-v845-jxx5-vc9f"],
    },
    {
        "source": "curated_local",
        "advisory_id": "GHSA-h5c8-rqwp-cp95",
        "aliases": ["CVE-2024-22195"],
        "summary": "Jinja2 cross-site scripting (XSS) via xmlattr filter key injection",
        "severity": "MEDIUM",
        "cvss_score": 6.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cwe_ids": ["CWE-79"],
        "affected_ranges": [
            {
                "ecosystem": "pip",
                "package_name": "jinja2",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "3.1.3"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/GHSA-h5c8-rqwp-cp95"],
    },
    {
        "source": "curated_local",
        "advisory_id": "GHSA-2gwj-7jmv-h26r",
        "aliases": ["CVE-2024-24680"],
        "summary": "Django potential denial-of-service vulnerability in intcomma template filter",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "cwe_ids": ["CWE-400"],
        "affected_ranges": [
            {
                "ecosystem": "pip",
                "package_name": "django",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "4.2"}, {"fixed": "4.2.10"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/GHSA-2gwj-7jmv-h26r"],
    },
    {
        "source": "curated_local",
        "advisory_id": "GHSA-2m57-hf25-phgg",
        "aliases": ["CVE-2024-4340"],
        "summary": "sqlparse RecursionError denial of service when parsing deeply nested SQL statements",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "cwe_ids": ["CWE-674"],
        "affected_ranges": [
            {
                "ecosystem": "pip",
                "package_name": "sqlparse",
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "0.5.0"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/GHSA-2m57-hf25-phgg"],
    },
    {
        "source": "curated_local",
        "advisory_id": "GO-2023-2102",
        "aliases": ["CVE-2023-44487"],
        "summary": "golang.org/x/net HTTP/2 Rapid Reset denial-of-service vulnerability (CISA KEV actively exploited)",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "cwe_ids": ["CWE-400"],
        "affected_ranges": [
            {
                "ecosystem": "go",
                "package_name": "golang.org/x/net",
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "0.17.0"}],
                    }
                ],
            }
        ],
        "references": ["https://osv.dev/vulnerability/GO-2023-2102"],
    },
]
