# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""A signing authority for the tests of .github/scripts/prepared-images-verify, and its trusted root, which those tests
give gh attestation verify through --custom-trusted-root.

gh chooses the policy for a custom trusted root by the organization of the issuer of each authority's lowest CA
certificate. For an organization that is neither sigstore.dev nor GitHub, Inc., it builds a verifier that needs one
observer timestamp, and a transparency log entry only when the root lists a log (cli/cli
pkg/cmd/attestation/verification/sigstore.go, createCustomVerifiers and newCustomVerifier). So this authority has a
root and an intermediate CA of its own organization, which issue leaf certificates as Fulcio issues them to a GitHub
Actions workflow, and a timestamp authority, whose RFC 3161 timestamp of a bundle's signature is that observer
timestamp. Its trusted root lists no log. A bundle is what actions/attest stores: a DSSE envelope of an in-toto
statement of SLSA provenance v1 over one subject digest, signed with the leaf certificate's key."""
import base64
import dataclasses
import datetime
import hashlib
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ORGANIZATION = "OSS Verify test authority"
GITHUB = "https://github.com"
OSS_VERIFY = f"{GITHUB}/theorem-labs/oss-verify"
PUBLISHER = f"{OSS_VERIFY}/.github/workflows/prepared-images-publish.yaml"
ACTIONS_ISSUER = "https://token.actions.githubusercontent.com"
SUBJECT_NAME = "ghcr.io/theorem-labs/oss-fuzz-theorems-toolchain"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
BUNDLE_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
# Fulcio's certificate extensions (sigstore/fulcio docs/oid-info.md). The first holds its value's bytes as they are,
# and the others a DER UTF8String.
FULCIO = "1.3.6.1.4.1.57264.1."
ISSUER_RAW, ISSUER, BUILD_SIGNER_URI, BUILD_SIGNER_DIGEST, RUNNER_ENVIRONMENT, SOURCE_REPOSITORY_URI, \
    SOURCE_REPOSITORY_DIGEST, SOURCE_REPOSITORY_REF, SOURCE_REPOSITORY_IDENTIFIER, SOURCE_REPOSITORY_OWNER_URI, \
    SOURCE_REPOSITORY_OWNER_IDENTIFIER, BUILD_CONFIG_URI, BUILD_CONFIG_DIGEST, BUILD_TRIGGER, RUN_INVOCATION_URI, \
    SOURCE_REPOSITORY_VISIBILITY = (FULCIO + str(n) for n in (1, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
                                                                  21, 22))
SHA256 = "2.16.840.1.101.3.4.2.1"
ECDSA_SHA256 = "1.2.840.10045.4.3.2"
SIGNED_DATA = "1.2.840.113549.1.7.2"
TST_INFO = "1.2.840.113549.1.9.16.1.4"
CONTENT_TYPE = "1.2.840.113549.1.9.3"
MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
TSA_POLICY = "1.3.6.1.4.1.32473.1"  # RFC 5612's example arc


@dataclasses.dataclass(frozen=True)
class Signer:
    """The identity that a leaf certificate names. `workflow` is the workflow file at its ref that ran the job, which
    Fulcio puts in the SAN and the build signer URI. `caller` is the run's own workflow when it called `workflow`, the
    build config URI; else that is `workflow` too. `source_repository` and `source_ref` are the run's repository and
    ref."""
    workflow: str
    source_ref: str
    source_repository: str = OSS_VERIFY
    caller: str | None = None


# Verification v8's reuse-boundary cases. Only "main" is the publisher on main; for each other one at least one pin of
# the verify step fails, and "Main", "caller-other-ref", "caller-other-repository", "builder" and "other-workflow" each
# fail one pin alone: the source ref, the source ref, the source repository, the workflow and the workflow.
SIGNERS = {
    "main": Signer(f"{PUBLISHER}@refs/heads/main", "refs/heads/main"),
    "other-ref": Signer(f"{PUBLISHER}@refs/heads/feature", "refs/heads/feature"),
    "Main": Signer(f"{PUBLISHER}@refs/heads/main", "refs/heads/Main"),
    "caller-other-ref": Signer(f"{PUBLISHER}@refs/heads/main", "refs/heads/feature",
                               caller=f"{OSS_VERIFY}/.github/workflows/caller.yaml@refs/heads/feature"),
    "caller-other-repository": Signer(
        f"{PUBLISHER}@refs/heads/main", "refs/heads/main", source_repository=f"{GITHUB}/theorem-labs/another",
        caller=f"{GITHUB}/theorem-labs/another/.github/workflows/caller.yaml@refs/heads/main"),
    "main-suffix": Signer(f"{PUBLISHER}@refs/heads/main-suffix", "refs/heads/main-suffix"),
    "builder": Signer(f"{OSS_VERIFY}/.github/workflows/prepared-images.yaml@refs/heads/main", "refs/heads/main"),
    "other-workflow": Signer(f"{OSS_VERIFY}/.github/workflows/tests.yaml@refs/heads/main", "refs/heads/main"),
}


def _der(tag, content):
    size = len(content)
    if size < 0x80:
        return bytes([tag, size]) + content
    length = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + content


def _sequence(*items):
    return _der(0x30, b"".join(items))


def _set(*items):
    # DER orders a SET OF by its elements' encodings, as Go's encoding/asn1 does when pkcs7 encodes the signed
    # attributes again to check their signature.
    return _der(0x31, b"".join(sorted(items)))


def _integer(value):
    return _der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def _oid(dotted):
    arcs = [int(arc) for arc in dotted.split(".")]
    body = b""
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        chunk = [arc & 0x7F]
        while arc > 0x7F:
            arc >>= 7
            chunk.append(0x80 | arc & 0x7F)
        body += bytes(reversed(chunk))
    return _der(0x06, body)


def _octets(data):
    return _der(0x04, data)


def _b64(data):
    return base64.b64encode(data).decode()


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANIZATION),
                      x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(subject, key, issuer, issuer_key, not_before, not_after, extensions):
    builder = x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject) \
        .public_key(key.public_key()).serial_number(x509.random_serial_number()) \
        .not_valid_before(not_before).not_valid_after(not_after) \
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    if issuer:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical=critical)
    return builder.sign(issuer_key, hashes.SHA256())


def _ca(path_length):
    return [(x509.BasicConstraints(ca=True, path_length=path_length), True),
            (x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                           data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                           encipher_only=False, decipher_only=False), True)]


def _signing(usage):
    return [(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                           data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                           encipher_only=False, decipher_only=False), True),
            (x509.ExtendedKeyUsage([usage]), True)]


class Authority:
    """A root and an intermediate CA, a timestamp authority under a root of its own, and the trusted root that lists
    them, all made now with fresh keys."""

    def __init__(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        self.start, end = now - datetime.timedelta(days=1), now + datetime.timedelta(days=2)
        self.root_key, self.intermediate_key, self.tsa_root_key, self.tsa_key = (
            ec.generate_private_key(ec.SECP256R1()) for _ in range(4))
        self.root = _certificate(_name("oss-verify test root"), self.root_key, None, self.root_key, self.start, end,
                                 _ca(1))
        self.intermediate = _certificate(_name("oss-verify test intermediate"), self.intermediate_key, self.root,
                                         self.root_key, self.start, end, _ca(0))
        self.tsa_root = _certificate(_name("oss-verify test timestamp root"), self.tsa_root_key, None,
                                     self.tsa_root_key, self.start, end, _ca(0))
        self.tsa = _certificate(_name("oss-verify test timestamp authority"), self.tsa_key, self.tsa_root,
                                self.tsa_root_key, self.start, end, _signing(ExtendedKeyUsageOID.TIME_STAMPING))

    def trusted_root(self):
        """The trusted root as gh reads it: JSON lines, each one sigstore TrustedRoot, here one."""
        def authority(common_name, uri, chain):
            return {"subject": {"organization": ORGANIZATION, "commonName": common_name}, "uri": uri,
                    "certChain": {"certificates": [
                        {"rawBytes": _b64(certificate.public_bytes(serialization.Encoding.DER))}
                        for certificate in chain]},
                    "validFor": {"start": self.start.strftime("%Y-%m-%dT%H:%M:%SZ")}}
        trusted = {
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs": [], "ctlogs": [],
            "certificateAuthorities": [authority("oss-verify test intermediate", "https://fulcio.test.invalid",
                                                 [self.intermediate, self.root])],
            "timestampAuthorities": [authority("oss-verify test timestamp authority", "https://tsa.test.invalid",
                                               [self.tsa, self.tsa_root])],
        }
        return json.dumps(trusted) + "\n"

    def leaf(self, key, signer, now):
        """A certificate for `key` as Fulcio issues one to `signer`'s job, valid from a minute before `now` to ten
        minutes after it."""
        repository = signer.source_repository
        owner = repository.rsplit("/", 1)[0]
        values = {
            ISSUER: ACTIONS_ISSUER, BUILD_SIGNER_URI: signer.workflow, BUILD_SIGNER_DIGEST: COMMIT,
            RUNNER_ENVIRONMENT: "github-hosted", SOURCE_REPOSITORY_URI: repository, SOURCE_REPOSITORY_DIGEST: COMMIT,
            SOURCE_REPOSITORY_REF: signer.source_ref, SOURCE_REPOSITORY_IDENTIFIER: "1429568498",
            SOURCE_REPOSITORY_OWNER_URI: owner, SOURCE_REPOSITORY_OWNER_IDENTIFIER: "212152656",
            BUILD_CONFIG_URI: signer.caller or signer.workflow, BUILD_CONFIG_DIGEST: COMMIT,
            BUILD_TRIGGER: "workflow_run", RUN_INVOCATION_URI: f"{repository}/actions/runs/1/attempts/1",
            SOURCE_REPOSITORY_VISIBILITY: "public",
        }
        extensions = [(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(signer.workflow)]), True),
                      *_signing(ExtendedKeyUsageOID.CODE_SIGNING),
                      (x509.UnrecognizedExtension(x509.ObjectIdentifier(ISSUER_RAW), ACTIONS_ISSUER.encode()), False)]
        extensions += [(x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), _der(0x0C, value.encode())), False)
                       for oid, value in values.items()]
        return _certificate(x509.Name([]), key, self.intermediate, self.intermediate_key,
                            now - datetime.timedelta(minutes=1), now + datetime.timedelta(minutes=10), extensions)

    def timestamp(self, signature, now):
        """An RFC 3161 TimeStampResp, granted, whose token stamps the SHA-256 of `signature` at `now`."""
        tst_info = _sequence(_integer(1), _oid(TSA_POLICY),
                             _sequence(_sequence(_oid(SHA256)), _octets(hashlib.sha256(signature).digest())),
                             _integer(x509.random_serial_number()),
                             _der(0x18, now.strftime("%Y%m%d%H%M%SZ").encode()))
        attributes = _set(_sequence(_oid(CONTENT_TYPE), _set(_oid(TST_INFO))),
                          _sequence(_oid(MESSAGE_DIGEST), _set(_octets(hashlib.sha256(tst_info).digest()))))
        signer_info = _sequence(
            _integer(1), _sequence(self.tsa.issuer.public_bytes(), _integer(self.tsa.serial_number)),
            _sequence(_oid(SHA256)), b"\xa0" + attributes[1:], _sequence(_oid(ECDSA_SHA256)),
            _octets(self.tsa_key.sign(attributes, ec.ECDSA(hashes.SHA256()))))
        signed_data = _sequence(_integer(3), _set(_sequence(_oid(SHA256))),
                                _sequence(_oid(TST_INFO), _der(0xA0, _octets(tst_info))),
                                _der(0xA0, self.tsa.public_bytes(serialization.Encoding.DER)), _set(signer_info))
        return _sequence(_sequence(_integer(0)), _sequence(_oid(SIGNED_DATA), _der(0xA0, signed_data)))

    def bundle(self, digest, signer=SIGNERS["main"]):
        """A sigstore bundle v0.3 whose statement says that `signer` built the subject `digest` (sha256:<hex>)."""
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        workflow = signer.caller or signer.workflow
        path, _, ref = workflow.partition("@")
        repository, _, workflow_path = path.partition("/.github/")
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": SUBJECT_NAME, "digest": {"sha256": digest.removeprefix("sha256:")}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://actions.github.io/buildtypes/workflow/v1",
                    "externalParameters": {"workflow": {"ref": ref, "repository": repository,
                                                        "path": f".github/{workflow_path}"}},
                    "internalParameters": {"github": {"event_name": "workflow_run", "repository_id": "1429568498",
                                                      "repository_owner_id": "212152656",
                                                      "runner_environment": "github-hosted"}},
                    "resolvedDependencies": [{"uri": f"git+{signer.source_repository}@{signer.source_ref}",
                                              "digest": {"gitCommit": COMMIT}}],
                },
                "runDetails": {
                    "builder": {"id": signer.workflow},
                    "metadata": {"invocationId": f"{signer.source_repository}/actions/runs/1/attempts/1"},
                },
            },
        }
        payload = json.dumps(statement).encode()
        key = ec.generate_private_key(ec.SECP256R1())
        encoded = b"DSSEv1 %d %s %d %s" % (len(PAYLOAD_TYPE), PAYLOAD_TYPE.encode(), len(payload), payload)
        signature = key.sign(encoded, ec.ECDSA(hashes.SHA256()))
        leaf = self.leaf(key, signer, now)
        bundle = {
            "mediaType": BUNDLE_TYPE,
            "verificationMaterial": {
                "certificate": {"rawBytes": _b64(leaf.public_bytes(serialization.Encoding.DER))},
                "tlogEntries": [],
                "timestampVerificationData": {"rfc3161Timestamps": [
                    {"signedTimestamp": _b64(self.timestamp(signature, now))}]},
            },
            "dsseEnvelope": {"payload": _b64(payload), "payloadType": PAYLOAD_TYPE,
                             "signatures": [{"sig": _b64(signature), "keyid": ""}]},
        }
        return json.dumps(bundle).encode()
