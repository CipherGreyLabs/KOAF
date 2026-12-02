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

## Windows distribution channels

Store MSIX is the first route to evaluate. Microsoft signs the package after
certification. Use the reserved Partner Center identity and package the desktop
launcher directly. The Store route does not confer Authenticode trust on the
standalone downloads. Keep the existing standalone release gate.

Qualify the installed MSIX on a standard account. Compare collector evidence
with the standalone build, including registry reads, PowerShell jobs and
timeouts. Confirm PyInstaller extraction, browser launch and loopback access,
duplicate launches, shutdown, updating and uninstall. Declare only the desktop
full-trust capability and explain why it is needed for local assessment in
certification notes. Review the publisher display and EU disclosures before
submitting. See the [Store readiness checklist](https://learn.microsoft.com/en-us/windows/apps/publish/store-readiness-checklist).

For standalone releases, bind the signing request to the protected source
commit and the unsigned CI artifact digests. Sign the launcher and CLI before
bundling them in the installer, then sign the completed installer. Verify both
the installer and its extracted executables. Verify the signed bytes on a clean
Windows test system before producing the final checksum manifests and build
attestations. Publication must verify the same bytes and trusted signer. Keep
provider submission credentials outside build and publication jobs.

Python distributions can have a separate publication gate if the asset set is
explicitly Python-only. Require exact-source CI, wheel reproducibility,
installation tests, lock and dependency checks, SBOM, checksums and provenance.
Use distinct channel metadata so a Python release cannot imply availability of
signed Windows binaries.
