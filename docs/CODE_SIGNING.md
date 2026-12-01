# Code signing policy

The v0.2.0 Windows preview is unsigned. SCOPE requires an Authenticode
signature from an approved signing identity for subsequent public Windows
releases. The project is seeking a trusted open-source signing service.

Repository maintainers author and review changes. A designated maintainer with
release authority approves each signing request. Maintainers with signing access
must use multi-factor authentication on GitHub and the signing service. The
signing service must verify the protected GitHub repository and build origin.

Sign the SCOPE desktop executable, console client and installer from the
reviewed build, with a trusted timestamp. Store the submission credential as a
restricted GitHub Actions secret and keep the private key with the signing
provider. Record the approved certificate
thumbprint as `SCOPE_WINDOWS_SIGNER_THUMBPRINT`. Review certificate rotations
against the provider's records before changing that value.

Verify the signed executable before smoke testing it. Compute checksums and
issue build attestations after signing. Release only the tested signed bytes.
Qualify the browser-downloaded executable on a clean Windows standard account
with SmartScreen active and Mark of the Web intact. Record the result separately
from Microsoft Defender Antivirus detections.

SCOPE reads local settings and redacts reports by default. It sends no
application data to external services unless the operator enables external
lookups. See the [privacy and security notes](../SECURITY.md) and the [ipify
service description](https://www.ipify.org/) and [IPinfo privacy
policy](https://ipinfo.io/privacy-policy) for the optional lookup providers.
