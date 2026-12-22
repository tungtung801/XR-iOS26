# Same-device activation record handling

`flash --execute` reads five files from the XR's native iOS 18 Data volume before it populates any XR26 volume.

- `activation_record.plist`
- `mobileactivationd_data_ark.plist`
- `com.apple.commcenter.device_specific_nobackup.plist`
- `com.apple.purplebuddy.plist`
- `IC-Info.sisv`

The command verifies the live maintenance ECID against the ticketed XR, checks the native System volume reports iOS 18.7.12 build `22H390`, and reads the files from the native Data volume mounted read-only. The five-file set includes the Data Ark file used by the XRa1n same-device restore helper. The backup is stored under `workspace/xr26-inspector/private/activation-records/<ECID>`. Each file and manifest is mode `0600`, and the directories are mode `0700`. The backup directory is reused on resume only when the ECID, source IPSW hash, file set and SHA-256 values match.

After XR26-Data is populated and its role is applied, the workflow restores the files to the active Data System UUID and the documented CommCenter, PurpleBuddy and FairPlay paths. It saves any existing target copies in the same private backup directory before replacing them. Restored files are assigned the source file's owner, group and mode, then locked with `uchg`. Their parent directories keep `flags=none`. The maintenance workflow uses `/usr/sbin/mtree` for flag and metadata changes.

Activation records can include device, carrier and account-related data. Keep the private backup on the same trusted Mac and retain it only as long as needed. The project contains no activation record values, IC-Info files, or device-specific manifests. `.gitignore` excludes these filenames and the activation backup directory.

The feature copies local state from one XR. It does not create or modify an Apple activation response, remove Activation Lock, or guarantee that Apple's activation service will accept the records on iOS 26.0.1. That outcome still depends on Apple's server-side validation and the compatibility of the records with the newer operating system.

`repair-userland` does not capture or restore activation files. This flow is part of `flash` so capture runs before the first XR26 volume write and restore runs before the first iOS 26 boot.

## Explicit clean activation mode

`flash --clean-activation` is a dry-run preview of an alternate installation mode. With `--execute`, it verifies the same-device identity and native iOS 18 System version read-only, without mounting native Data to copy activation records. It does not restore any of the five files, suppress Setup Assistant, or authorize the device. Normal Apple Account and activation checks remain required; activation may fail on unsupported hardware.

Start from a fresh maintenance session after any timed-out mount. Use `--clean-activation` again on every resume of a clean-mode installation. The installer refuses to switch modes after possible persistent writes and refuses to reuse XR26 volumes without a matching clean-mode checkpoint. Native APFS role and Preboot changes still occur in the installation itself; this mode is not a data-preservation guarantee. No firmware rebuild is needed for this host-side workflow option.
