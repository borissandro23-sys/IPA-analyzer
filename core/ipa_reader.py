"""Read IPA metadata and inspect every Mach-O binary without extracting files."""
import plistlib
import zipfile
from pathlib import PurePosixPath
from .macho_parser import MachOError, parse_macho

MAX_ARCHIVE_ENTRIES=20_000
MAX_INFO_PLIST_SIZE=8*1024*1024
MAX_EXECUTABLE_SIZE=512*1024*1024
MAX_TOTAL_MACHO_SIZE=1024*1024*1024
MACHO_MAGICS={b"\xCE\xFA\xED\xFE",b"\xCF\xFA\xED\xFE",b"\xFE\xED\xFA\xCE",b"\xFE\xED\xFA\xCF",
              b"\xCA\xFE\xBA\xBE",b"\xBE\xBA\xFE\xCA",b"\xCA\xFE\xBA\xBF",b"\xBF\xBA\xFE\xCA"}

class IPAError(ValueError):
    """Raised when an IPA cannot be safely inspected."""

def _safe_member_name(name: str) -> bool:
    path=PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts and "\\" not in name

def _version_tuple(value):
    if not isinstance(value,str) or not value:
        return None
    try:
        parts=tuple(int(part) for part in value.split("."))
    except ValueError:
        return None
    return parts if parts and all(part>=0 for part in parts) else None

def _read_info_plists(archive,entries):
    bundles=[]
    for entry in entries:
        name=entry.filename
        if not name.startswith("Payload/") or not name.endswith("/Info.plist") or entry.file_size>MAX_INFO_PLIST_SIZE:
            continue
        try:
            info=plistlib.loads(archive.read(entry))
        except (plistlib.InvalidFileException,ValueError,OSError,RuntimeError):
            continue
        if isinstance(info,dict):
            bundle_dir=name.rsplit("/",1)[0]
            executable=info.get("CFBundleExecutable")
            if isinstance(executable,str) and executable and "/" not in executable and "\\" not in executable:
                bundles.append({
                    "bundle_path":bundle_dir,"executable_path":f"{bundle_dir}/{executable}",
                    "bundle_identifier":info.get("CFBundleIdentifier"),
                    "bundle_name":info.get("CFBundleDisplayName") or info.get("CFBundleName"),
                    "bundle_type":info.get("CFBundlePackageType"),
                    "bundle_version":info.get("CFBundleShortVersionString"),
                    "minimum_ios_declared":info.get("MinimumOSVersion"),
                    "sdk_name":info.get("DTSDKName"),
                })
    return bundles

def _max_version_record(records):
    valid=[(_version_tuple(item["version"]),item) for item in records]
    valid=[(version,item) for version,item in valid if version is not None]
    if not valid:
        return None,[]
    highest=max(version for version,_ in valid)
    return ".".join(str(part) for part in highest),[item for version,item in valid if version==highest]

def inspect_ipa(ipa_path: str) -> dict:
    try:
        archive=zipfile.ZipFile(ipa_path,"r")
    except (OSError,zipfile.BadZipFile) as exc:
        raise IPAError(f"Cannot open IPA: {exc}") from exc
    with archive:
        entries=archive.infolist()
        if len(entries)>MAX_ARCHIVE_ENTRIES:
            raise IPAError(f"Archive contains too many entries ({len(entries)})")
        for entry in entries:
            if not _safe_member_name(entry.filename):
                raise IPAError(f"Unsafe archive path: {entry.filename!r}")
        bundles=_read_info_plists(archive,entries)
        app_bundles=[b for b in bundles if b["bundle_path"].endswith(".app")]
        if not app_bundles:
            raise IPAError("No Payload/*.app/Info.plist found")
        main_bundle=min(app_bundles,key=lambda item:(item["bundle_path"].count("/"),item["bundle_path"]))
        main_info_entry=next((e for e in entries if e.filename==main_bundle["bundle_path"]+"/Info.plist"),None)
        if main_info_entry is None or main_info_entry.file_size>MAX_INFO_PLIST_SIZE:
            raise IPAError("Main app Info.plist is missing or too large")
        try:
            main_info=plistlib.loads(archive.read(main_info_entry))
        except (plistlib.InvalidFileException,ValueError,OSError,RuntimeError) as exc:
            raise IPAError(f"Cannot read main Info.plist: {exc}") from exc
        if not isinstance(main_info,dict):
            raise IPAError("Main Info.plist root is not a dictionary")
        main_executable=main_bundle["executable_path"]
        entry_by_name={}
        for entry in entries:
            entry_by_name.setdefault(entry.filename,entry)
        main_entry=entry_by_name.get(main_executable)
        if main_entry is None:
            raise IPAError(f"Main executable not found: {main_executable}")
        if main_entry.file_size>MAX_EXECUTABLE_SIZE:
            raise IPAError("Main executable exceeds the size limit")

        binary_records=[]
        total_macho_bytes=0
        seen_names=set()
        candidate_names=[b["executable_path"] for b in bundles]
        candidate_names.extend(e.filename for e in entries if e.filename.startswith("Payload/") and not e.is_dir())
        for name in candidate_names:
            if name in seen_names:
                continue
            seen_names.add(name)
            entry=entry_by_name.get(name)
            if entry is None or entry.is_dir() or entry.file_size<4 or entry.file_size>MAX_EXECUTABLE_SIZE:
                continue
            try:
                with archive.open(entry,"r") as member:
                    magic=member.read(4)
                    if magic not in MACHO_MAGICS:
                        continue
                    total_macho_bytes+=entry.file_size
                    if total_macho_bytes>MAX_TOTAL_MACHO_SIZE:
                        raise IPAError("Total Mach-O data exceeds the scan limit")
                    data=magic+member.read(entry.file_size-4)
                architectures=parse_macho(data)
            except IPAError:
                raise
            except (OSError,RuntimeError,zipfile.BadZipFile,MachOError) as exc:
                binary_records.append({"path":name,"size":entry.file_size,"error":str(exc)})
                continue
            owner=next((b for b in bundles if name==b["executable_path"]),None)
            binary_records.append({
                "path":name,"size":entry.file_size,
                "bundle_path":owner["bundle_path"] if owner else None,
                "bundle_identifier":owner["bundle_identifier"] if owner else None,
                "bundle_name":owner["bundle_name"] if owner else None,
                "bundle_type":owner["bundle_type"] if owner else None,
                "is_main_executable":name==main_executable,"architectures":architectures,
            })
        main_record=next((item for item in binary_records if item["path"]==main_executable),None)
        if main_record is None or "architectures" not in main_record:
            raise IPAError("Main executable is not a recognized Mach-O binary")

        architecture_counts={}
        linked_libraries=set()
        encryption_records=[]
        minimum_evidence=[]
        for bundle in bundles:
            declared=bundle.get("minimum_ios_declared")
            if declared:
                minimum_evidence.append({"version":str(declared),"source":"Info.plist MinimumOSVersion",
                    "path":bundle["bundle_path"]+"/Info.plist","bundle_identifier":bundle.get("bundle_identifier")})
        for binary in binary_records:
            for arch in binary.get("architectures",[]):
                label=arch["architecture"]
                architecture_counts[label]=architecture_counts.get(label,0)+1
                linked_libraries.update(arch.get("linked_libraries",[]))
                if arch.get("encryption") is not None:
                    encryption_records.append({"path":binary["path"],"architecture":label,**arch["encryption"]})
                if arch.get("platform")=="IOS" and arch.get("minimum_os"):
                    minimum_evidence.append({"version":arch["minimum_os"],"source":"Mach-O deployment target",
                        "path":binary["path"],"architecture":label,"bundle_identifier":binary.get("bundle_identifier")})

        main_architectures=main_record["architectures"]
        main_declared=main_info.get("MinimumOSVersion")
        main_binary_min,_=_max_version_record([{"version":a["minimum_os"]} for a in main_architectures
            if a.get("platform")=="IOS" and a.get("minimum_os")])
        factual_min,highest_evidence=_max_version_record(minimum_evidence)
        detected_sdk=next((a.get("sdk_version") for a in main_architectures
            if a.get("platform")=="IOS" and a.get("sdk_version")),None)
        return {
            "file":str(ipa_path),
            "bundle_identifier":main_info.get("CFBundleIdentifier"),
            "bundle_name":main_info.get("CFBundleDisplayName") or main_info.get("CFBundleName"),
            "version":main_info.get("CFBundleShortVersionString"),
            "build":main_info.get("CFBundleVersion"),
            "minimum_ios":factual_min,
            "minimum_ios_analysis":{
                "factual_minimum_ios":factual_min,
                "main_app_info_plist_minimum":main_declared,
                "main_executable_macho_minimum":main_binary_min,
                "highest_constraints":highest_evidence,
                "all_constraints":minimum_evidence,
                "status":"determined_from_metadata" if factual_min else "not_declared_or_not_detected",
                "method":"Maximum of valid iOS deployment targets in bundle Info.plist files and iOS-device Mach-O version load commands.",
                "caveat":"Metadata cannot prove runtime compatibility or detect undocumented API usage.",
            },
            "sdk_version":detected_sdk,"bundles":bundles,
            "linked_libraries":sorted(linked_libraries),"encryption":encryption_records,
            "executable":main_executable,"architectures":main_record["architectures"],
            "binary_count":len(binary_records),"architecture_counts":architecture_counts,
            "binaries":binary_records,
            "notes":[
                "All recognizable Mach-O files under Payload are inspected, including declared bundle executables.",
                "The factual minimum iOS is the highest valid deployment target declared by bundle metadata and iOS-device Mach-O slices.",
                "Simulator, macOS, tvOS, and watchOS Mach-O deployment targets are excluded from the iOS minimum.",
                "Deployment metadata does not guarantee runtime compatibility.",
                "No extraction, execution, decryption, conversion, or modification of the IPA was performed.",
            ],
        }
