# IPA64-Converter

IPA64-Converter inspects iOS IPA archives without extracting or executing their contents.

## Current features

- Reads app, extension, and framework Info.plist metadata.
- Detects thin Mach-O and universal FAT/FAT64 binaries.
- Recognizes ARMv6, ARMv7, ARMv7s, ARM64, ARM64e, i386, and x86_64.
- Inspects recognizable Mach-O files throughout Payload.
- Parses load commands, linked dynamic libraries, symbol tables, Objective-C class names, SDK versions, platform identifiers, and encryption flags.
- Reports per-binary architecture and deployment target.
- Calculates the factual minimum iOS declared by the package: the highest valid iOS deployment target found in bundle MinimumOSVersion keys and iOS-device Mach-O version commands.
- Excludes simulator, macOS, tvOS, and watchOS deployment targets from the iOS calculation.
- Exports a detailed JSON report.

## Minimum iOS calculation

The JSON report includes:

- minimum_ios: calculated package deployment floor.
- minimum_ios_analysis.main_app_info_plist_minimum: MinimumOSVersion from the main app.
- minimum_ios_analysis.main_executable_macho_minimum: deployment target in the main executable's iOS Mach-O slice.
- minimum_ios_analysis.all_constraints: every detected bundle and device-iOS Mach-O constraint.
- minimum_ios_analysis.highest_constraints: the evidence that determines the calculated floor.

The calculation takes the highest valid version among app and embedded bundle MinimumOSVersion values and iOS-device Mach-O deployment targets. A higher minimum in an embedded extension or framework can raise the package's declared minimum.

This is a metadata-based result, not a guarantee that the app runs on that iOS release. It cannot detect undocumented API use, weak-linking mistakes, runtime checks, missing services, or compatibility problems. If deployment metadata is absent, the result is undetermined rather than guessed.

## Requirements and usage

- Python 3.10 or newer
- No third-party packages

Run on Windows:

    py -3 main.py "C:\path\to\Example.ipa" --output report.json

The report is printed to the terminal and optionally saved as JSON. The original IPA is never modified.

## Limitations

ARMv6/ARMv7 machine code cannot be converted to ARM64 by changing a Mach-O header or relabeling the CPU type. A genuine port normally needs source code and compatible dependencies, or substantial reverse engineering and reimplementation.

The tool does not bypass code signing, DRM, encryption, or platform security. Encryption flags report Mach-O metadata only; no decryption is attempted.
