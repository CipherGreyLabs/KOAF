"""Write a PyInstaller version resource from the installed SCOPE package."""

import sys
from importlib.metadata import version
from pathlib import Path

product_version = version("scope-assessment")
major, minor, patch = (int(part) for part in product_version.split("."))
file_version = (major, minor, patch, 0)
original_filename = sys.argv[2] if len(sys.argv) > 2 else "scope-windows-x64.exe"
file_description = (
    sys.argv[3] if len(sys.argv) > 3 else "SCOPE security and privacy assessment"
)
Path(sys.argv[1]).write_text(
    f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={file_version}, prodvers={file_version},
                    mask=0x3f, flags=0, OS=0x40004, fileType=1,
                    subtype=0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904b0', [
      StringStruct('CompanyName', 'CipherGreyLabs'),
      StringStruct('FileDescription', {file_description!r}),
      StringStruct('FileVersion', {product_version!r}),
      StringStruct('InternalName', 'SCOPE'),
      StringStruct('OriginalFilename', {original_filename!r}),
      StringStruct('ProductName', 'SCOPE'),
      StringStruct('ProductVersion', {product_version!r}),
    ])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ])
""",
    encoding="utf-8",
)
