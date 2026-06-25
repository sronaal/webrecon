import re
import ssl
import socket
from datetime import datetime


class CertAnalyzer:

    def __init__(self, target: str, port: int = 443, timeout: int = 15):
        self.target = target
        self.port = port
        self.timeout = timeout

    def analyze(self) -> dict:
        result = {
            "subject": "",
            "issuer": "",
            "serial": "",
            "version": "",
            "not_before": "",
            "not_after": "",
            "sans": [],
            "fingerprint_sha256": "",
            "valid": False,
            "self_signed": False,
            "wildcard": False,
            "error": None,
        }
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            with socket.create_connection(
                (self.target, self.port), timeout=self.timeout
            ) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cert = ssock.getpeercert(binary_form=True)
                    if not cert:
                        result["error"] = "No certificate returned"
                        return result

                    from cryptography import x509
                    from cryptography.hazmat.primitives import hashes
                    cert_obj = x509.load_der_x509_certificate(cert)

                    result["subject"] = str(cert_obj.subject)
                    result["issuer"] = str(cert_obj.issuer)
                    result["serial"] = str(cert_obj.serial_number)
                    result["version"] = str(cert_obj.version.value)
                    result["not_before"] = cert_obj.not_valid_before_utc.isoformat()
                    result["not_after"] = cert_obj.not_valid_after_utc.isoformat()
                    result["fingerprint_sha256"] = cert_obj.fingerprint(hashes.SHA256()).hex()
                    result["valid"] = cert_obj.not_valid_after_utc > datetime.now().astimezone()

                    try:
                        ext = cert_obj.extensions.get_extension_for_class(
                            x509.SubjectAlternativeName
                        )
                        sans = ext.value.get_values_for_type(x509.DNSName)
                        result["sans"] = [s for s in sans if s != self.target]
                    except x509.ExtensionNotFound:
                        pass

                    result["self_signed"] = str(cert_obj.subject) == str(cert_obj.issuer)
                    result["wildcard"] = any(
                        s.startswith("*.") for s in result["sans"]
                    )

        except ImportError:
            result["error"] = "cryptography library not available"
        except Exception as e:
            result["error"] = str(e)

        return result
