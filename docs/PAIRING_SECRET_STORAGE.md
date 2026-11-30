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

State path components are opened with `FILE_FLAG_OPEN_REPARSE_POINT` and checked for reparse-point attributes. The state directory and files are checked through opened handles for owner SID and an explicit DACL limited to the current user, SYSTEM, and BUILTIN Administrators. Unexpected owners, principals, or reparse points fail closed.

Newly created state directories receive a protected DACL. An existing directory is tightened to a protected DACL only after its owner and all existing ACE principals have been verified as the current user, SYSTEM, or BUILTIN Administrators; unexpected principals fail closed and ownership is never changed. Secret rotation flushes the file and uses `MoveFileEx` with `MOVEFILE_WRITE_THROUGH`. Consumption renames the secret to a random tombstone with write-through semantics before best-effort tombstone deletion. This prevents reuse after the original name has been removed. It is not a claim of verified power-loss durability; filesystem and storage-stack behavior still requires Windows hardware testing. Parent-path component checks are path-based and do not provide a kernel-level handle-relative traversal guarantee against a same-user process racing path replacement.

## Expiration policy: Level 2 decision required

The persisted legacy format contains only a hash and has no creation or expiry timestamp. No expiration interval is currently enforced.

A backward-compatible versioned record could add `version`, `hash`, `created_at`, and `expires_at`. However, retaining legacy records indefinitely would preserve unbounded validity, while treating all legacy records as expired would invalidate outstanding pairing invitations. A policy owner must decide:

1. The maximum pairing invitation lifetime.
2. Whether expiration starts at generation or first display.
3. Whether existing hash-only records are invalidated immediately during migration or receive a one-time migration grace period.

Until that decision is made, the storage format and existing issuance behavior remain unchanged. No TTL is guessed or silently introduced.
