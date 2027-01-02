"""
Certificate templates of Active Directory Certificate Services (AD CS).

A template has these keys. We leave out a key that has its default value.
  name        name of the template
  ekus        purposes of the certificate (EKU, extended key usage). A certificate without a purpose is valid for all
  version     schema version (default 2)
  enroll      groups that may request a certificate. DEPARTMENT is a random security group of a department
              with at least one user, and SERVER ADMINS is the group that manages the servers of the lowest tier.
              DOMAIN ADMINS and ENTERPRISE ADMINS have full control of every template.
  subject     the requester chooses the subject of the certificate (default False)
  approval    a certificate manager approves each request (default False)
  signatures  number of signatures by an enrollment agent that a request needs (default 0)
  dns         the certificate has the DNS name of the requester, which users do not have (default False). Without
              this key and without the key subject, the certificate has the user principal name (UPN) of the requester
  no_sid      the certificate does not have the security identifier (SID) of the requester (default False)
  policy      name of the issuance policy in the certificate (default None)

Sources:
  Default templates and their versions
      https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts
  Conditions for the escalations ESC1, ESC3 and ESC4
      https://specterops.io/blog/2021/06/17/certified-pre-owned/
  Conditions for ESC13
      https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/
  Conditions for ESC6, ESC9, ESC10, ESC16 and the right behind ESC14
      https://bloodhound.specterops.io/resources/edges/adcs-esc6a and the pages on the other edges
The names and the rights of the templates in CUSTOM_TEMPLATES and MISCONFIGURED_TEMPLATES are our assumption.
"""

CLIENT_AUTHENTICATION = "1.3.6.1.5.5.7.3.2"
SERVER_AUTHENTICATION = "1.3.6.1.5.5.7.3.1"
CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
SECURE_EMAIL = "1.3.6.1.5.5.7.3.4"
SMART_CARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
PKINIT_CLIENT_AUTHENTICATION = "1.3.6.1.5.2.3.4"
KDC_AUTHENTICATION = "1.3.6.1.5.2.3.5"
CERTIFICATE_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
ENCRYPTING_FILE_SYSTEM = "1.3.6.1.4.1.311.10.3.4"
FILE_RECOVERY = "1.3.6.1.4.1.311.10.3.4.1"
TRUST_LIST_SIGNING = "1.3.6.1.4.1.311.10.3.1"
DIRECTORY_EMAIL_REPLICATION = "1.3.6.1.4.1.311.21.19"
REMOTE_DESKTOP_AUTHENTICATION = "1.3.6.1.4.1.311.54.1.2"
ANY_PURPOSE = "2.5.29.37.0"

# An account can log in with a certificate that has one of these purposes, or none at all
AUTHENTICATION_EKUS = (CLIENT_AUTHENTICATION, PKINIT_CLIENT_AUTHENTICATION, SMART_CARD_LOGON, ANY_PURPOSE)

DOMAIN_CONTROLLER_GROUPS = ["DOMAIN CONTROLLERS", "ENTERPRISE READ-ONLY DOMAIN CONTROLLERS"]

# Templates that a new enterprise CA publishes by default
DEFAULT_TEMPLATES = [
    {"name": "Administrator", "version": 1, "enroll": [],
     "ekus": [TRUST_LIST_SIGNING, ENCRYPTING_FILE_SYSTEM, SECURE_EMAIL, CLIENT_AUTHENTICATION]},
    {"name": "Basic EFS", "version": 1, "enroll": ["DOMAIN USERS"], "ekus": [ENCRYPTING_FILE_SYSTEM]},
    {"name": "Computer", "version": 1, "enroll": ["DOMAIN COMPUTERS"], "dns": True,
     "ekus": [CLIENT_AUTHENTICATION, SERVER_AUTHENTICATION]},
    {"name": "Directory Email Replication", "enroll": DOMAIN_CONTROLLER_GROUPS, "dns": True,
     "ekus": [DIRECTORY_EMAIL_REPLICATION]},
    {"name": "Domain Controller", "version": 1, "enroll": DOMAIN_CONTROLLER_GROUPS, "dns": True,
     "ekus": [CLIENT_AUTHENTICATION, SERVER_AUTHENTICATION]},
    {"name": "Domain Controller Authentication", "enroll": DOMAIN_CONTROLLER_GROUPS, "dns": True,
     "ekus": [CLIENT_AUTHENTICATION, SERVER_AUTHENTICATION, SMART_CARD_LOGON]},
    {"name": "EFS Recovery Agent", "version": 1, "enroll": [], "ekus": [FILE_RECOVERY]},
    {"name": "Kerberos Authentication", "enroll": DOMAIN_CONTROLLER_GROUPS, "dns": True,
     "ekus": [CLIENT_AUTHENTICATION, SERVER_AUTHENTICATION, SMART_CARD_LOGON, KDC_AUTHENTICATION]},
    {"name": "Subordinate Certification Authority", "version": 1, "enroll": [], "subject": True, "ekus": []},
    {"name": "User", "version": 1, "enroll": ["DOMAIN USERS"],
     "ekus": [ENCRYPTING_FILE_SYSTEM, SECURE_EMAIL, CLIENT_AUTHENTICATION]},
    {"name": "Web Server", "version": 1, "enroll": [], "subject": True, "ekus": [SERVER_AUTHENTICATION]},
]

# Templates of the organization. None of them allows an escalation, but several of them miss only one condition of it.
CUSTOM_TEMPLATES = [
    {"name": "VPN User", "enroll": ["DOMAIN USERS"], "ekus": [CLIENT_AUTHENTICATION]},
    {"name": "Managed Web Server", "enroll": ["DEPARTMENT"], "subject": True, "approval": True,
     "ekus": [CLIENT_AUTHENTICATION, SERVER_AUTHENTICATION]},                      # ESC1, but with approval
    {"name": "Wireless Computer", "enroll": ["DOMAIN COMPUTERS"], "dns": True, "ekus": [CLIENT_AUTHENTICATION]},
    {"name": "Internal Web Server", "enroll": ["DEPARTMENT"], "subject": True,
     "ekus": [SERVER_AUTHENTICATION]},                                             # ESC1, but not for a login
    {"name": "Smart Card User", "enroll": ["DOMAIN USERS"], "signatures": 1,
     "ekus": [CLIENT_AUTHENTICATION, SMART_CARD_LOGON]},                           # only through an enrollment agent
    {"name": "Smart Card Enrollment Agent", "enroll": [],
     "ekus": [CERTIFICATE_REQUEST_AGENT]},                                         # ESC3, but only for administrators
    {"name": "Document Signing", "enroll": ["DEPARTMENT"], "policy": "Medium Assurance",
     "ekus": [CLIENT_AUTHENTICATION, SECURE_EMAIL]},                               # ESC13, but without a linked group
    {"name": "Code Signing Release", "enroll": ["DEPARTMENT"], "ekus": [CODE_SIGNING]},
    {"name": "Remote Desktop Host", "enroll": ["DOMAIN COMPUTERS"], "dns": True,
     "ekus": [REMOTE_DESKTOP_AUTHENTICATION]},
    {"name": "Device Enrollment", "enroll": ["DEPARTMENT"], "subject": True, "signatures": 1,
     "ekus": [CLIENT_AUTHENTICATION]},                                             # ESC1, but with a signature
    {"name": "Database Server", "enroll": ["SERVER ADMINS"], "subject": True, "ekus": [SERVER_AUTHENTICATION]},
    {"name": "Mail Encryption", "enroll": ["DOMAIN USERS"], "ekus": [SECURE_EMAIL]},
]

# Templates with one misconfiguration each. We add the group that can use it (see certificate_services.py).
# The templates for ESC6a, ESC9a and ESC9b allow an escalation only together with a setting of a CA or a
# domain controller. ESC6b, ESC10, ESC14 and ESC16 need no template of their own.
MISCONFIGURED_TEMPLATES = {
    "ESC1": {"name": "Partner Access", "enroll": [], "subject": True, "ekus": [CLIENT_AUTHENTICATION]},
    "ESC3": {"name": "Help Desk Enrollment Agent", "enroll": [], "ekus": [CERTIFICATE_REQUEST_AGENT]},
    "ESC4": {"name": "Department Login", "enroll": [], "ekus": [CLIENT_AUTHENTICATION]},
    "ESC13": {"name": "Privileged Smart Card", "enroll": [], "policy": "Privileged Access",
              "ekus": [CLIENT_AUTHENTICATION, SMART_CARD_LOGON]},
    "ESC6a": {"name": "Legacy Login", "enroll": [], "no_sid": True, "ekus": [CLIENT_AUTHENTICATION]},
    "ESC9a": {"name": "Legacy VPN User", "enroll": ["DOMAIN USERS"], "no_sid": True, "ekus": [CLIENT_AUTHENTICATION]},
    "ESC9b": {"name": "Legacy VPN Computer", "enroll": ["DOMAIN COMPUTERS"], "no_sid": True, "dns": True,
              "ekus": [CLIENT_AUTHENTICATION]},
}

# Settings of a domain controller for a login with a certificate: (number in the registry, its meaning)
# https://support.microsoft.com/help/5014754
FULL_ENFORCEMENT = (2, "Full enforcement mode")     # the certificate must belong to the account for sure
COMPATIBILITY_MODE = (1, "Compatibility mode")      # a certificate without a SID is accepted too
UPN_MAPPING = 0x04                                  # a login over TLS (Schannel) with the UPN only
MAPPING_METHODS = {
    0x04: "0x04: User principal name (UPN/SAN)",
    0x08: "0x08: Kerberos service-for-user (S4U) certificate",
    0x10: "0x10: Kerberos service-for-user (S4U) explicit certificate",
}
DEFAULT_MAPPING_METHODS = 0x18

# Issuance policies that AD CS creates by default, with the end of their object identifier (OID)
ISSUANCE_POLICIES = {"Low Assurance": "1.400", "Medium Assurance": "1.401", "High Assurance": "1.402"}
