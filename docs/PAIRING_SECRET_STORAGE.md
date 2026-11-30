# Pairing secret state: security and durability contract

Pairing secrets are generated with 192 bits of entropy. Only the SHA-256 digest is persisted.

## Authorization API

`ConsumePairingSecret` is the only supported authorization operation. It performs verification and consumption while holding the same cross-process lock. `CheckPairingSecret` was removed because a check followed by a separate invalidation is not a safe single-use operation.

The caller must validate the peer's Ed25519 certificate identity and device ID before consuming the secret. Trust persistence follows consumption. If trust persistence fails, the secret remains consumed and a new secret must be generated.

## Unix state protections

The state directory is opened component-by-component with `openat` and `O_NOFOLLOW`. The final directory must be owned by the effective user and have no group or other permission bits. Existing insecure directories are rejected, not chmod-repaired. The secret and lock files are opened relative to the directory handle with `O_NOFOLLOW`, then validated with `fstat` for regular-file type, owner, restrictive permissions, and a single hard link.

Secret rotation writes a new 0600 file, syncs the file, atomically renames it, and syncs the containing directory. Consumption unlinks the validated name while holding the lock and syncs the containing directory before reporting success.

These are filesystem-level durability requests, not a guarantee against every power-loss mode. They rely on the filesystem and storage stack honoring `fsync`. Network filesystems, FUSE implementations, controller write caches, virtualized storage, and hardware that misreports flush completion may provide weaker guarantees. No physical power-cut validation has been performed.

## Windows state protections

State path components are opened with `FILE_FLAG_OPEN_REPARSE_POINT` and checked for reparse-point attributes. Directory and file owner checks are performed through opened handles. Ownership acceptance is separate from DACL authorization: the owner may be the process token user, its default token owner, BUILTIN Administrators, or SYSTEM. This does not grant any of those principals access by itself. The DACL is independently restricted to the process token user, SYSTEM, and BUILTIN Administrators; a token default-owner group is not automatically granted full control. Unexpected owners, DACL principals, or reparse points fail closed.

Newly created state directories receive a protected DACL. The Windows installer provisions the service state tree before service startup, sets BUILTIN Administrators as the fixed owner, and grants full control only to the dedicated service-account SID, SYSTEM, and BUILTIN Administrators. It preflights every descendant before changing ACLs, rejects reparse points and files whose handle-reported hard-link count is not exactly one, and records original owner/group/DACL SDDL in a protected recovery journal. ACL changes are verified against the planned descriptors; a failed migration restores the snapshots, while an interrupted migration is rolled back from the journal on the next installer attempt. The later service-account ACL restriction also performs a hard-link/reparse preflight before recursive `icacls` changes. These preflights prevent known hard-link aliases from being modified by a rejected migration, but they remain path-based between validation and ACL update; same-privilege concurrent replacement is not fully excluded. At runtime, newly created directories receive a protected DACL for the service token user, SYSTEM, and BUILTIN Administrators. An existing directory is tightened only after its owner and all existing ACE principals have been verified; unexpected principals fail closed. Secret rotation flushes the file and uses `MoveFileEx` with `MOVEFILE_WRITE_THROUGH`. Consumption renames the secret to a random tombstone with write-through semantics before best-effort tombstone deletion. This prevents reuse after the original name has been removed. It is not a claim of verified power-loss durability; filesystem and storage-stack behavior still requires Windows hardware testing.

Windows state-directory traversal now opens the volume root once and opens each child directory with `NtCreateFile` relative to the already-validated parent handle, using `FILE_OPEN_REPARSE_POINT` and directory-only open options. This removes the former parent-component name-resolution race for directory traversal. Final pairing-secret and lock-file opens, temporary-file creation, and pairing-secret rename still use path-based Win32 opens/renames rather than a fully handle-relative operation set; installer ACL migration and subsequent `icacls` propagation are also path-based after a complete hard-link/reparse-point preflight. A same-privilege process may still race those remaining operations. The installer and service ACLs protect the ProgramData state tree against unprivileged replacement, but this is not a claim that all state mutations are kernel-bound to the validated directory handle.

## Expiration policy: Level 2 decision required

The persisted legacy format contains only a hash and has no creation or expiry timestamp. No expiration interval is currently enforced.

A backward-compatible versioned record could add `version`, `hash`, `created_at`, and `expires_at`. However, retaining legacy records indefinitely would preserve unbounded validity, while treating all legacy records as expired would invalidate outstanding pairing invitations. A policy owner must decide:

1. The maximum pairing invitation lifetime.
2. Whether expiration starts at generation or first display.
3. Whether existing hash-only records are invalidated immediately during migration or receive a one-time migration grace period.

Until that decision is made, the storage format and existing issuance behavior remain unchanged. No TTL is guessed or silently introduced.
