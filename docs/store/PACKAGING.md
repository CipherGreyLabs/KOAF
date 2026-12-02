# Microsoft Store package

On Windows x64, use PowerShell 7 and a Python 3.13 environment prepared with
`packaging/windows-requirements.lock`. Install the checkout using
`python -m pip install --no-deps --no-build-isolation .`. The Windows SDK
must provide the x64 MakeAppx and SignTool tools.

From the repository root, build a candidate with:

```powershell
packaging/msix/Build-Msix.ps1 -IdentityName '<Store package identity>' -Publisher '<Store publisher DN>' -Python .build-venv/Scripts/python.exe -OutputPath artifacts/msix/SCOPE-x64.msix
```

Use the values assigned to SCOPE by Partner Center. The manifest uses the
application version with a fourth component of zero. For local testing,
`-TestIdentity` generates a separate test identity and
`-TestIdentity -UpgradeFixture` builds a higher version for the lifecycle
test. The CI workflow signs the test packages with a short-lived test
certificate and removes the certificate after validation.

After an administrator has trusted the test certificate on a test PC,
run `packaging/msix/Test-Msix.ps1` from a standard account with the test
package paths, Python path, evidence path, `-RequireStandardUser` and
`-RequireBrowser`. Use a configured default browser. Run the Windows App
Certification Kit from an elevated interactive session, keep the report
private, and record its result against the candidate digest.

The WACK summary retains both the overall result and individual test
results. The optional Blocked executables test checks compatibility
with Windows in S mode. SCOPE supports desktop Windows outside S mode
and uses Windows PowerShell for its collectors.
[Microsoft Desktop Bridge tests](https://learn.microsoft.com/en-us/windows/uwp/debug-test-perf/windows-desktop-bridge-app-tests)

Use the [listing materials](LISTING.md) and [privacy policy](PRIVACY.md) for
the Store submission. Partner Center assigns the final identity and signs
the distributed app. See the [standalone signing policy](../CODE_SIGNING.md)
for the portable executable and Inno installer.
